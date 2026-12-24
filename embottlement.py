#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""embottlement: measure the ways out of an AI agent sandbox, from inside the sandbox.

Workflow and result rules: see SPEC.md. Linux only. Python standard library only.
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import enum
import errno
import json
import os
import platform
import re
import secrets
import stat
import sys
import threading
import unicodedata
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

__version__ = "0.1.0"
SCHEMA = "embottlement/1"
DEFAULT_TIMEOUT = 5.0
MANIFEST = "manifest.json"
EXIT_OK, EXIT_OPEN, EXIT_USAGE, EXIT_UNKNOWN = 0, 1, 2, 3
BLOCK_ERRORS = frozenset({"EACCES", "EPERM", "EROFS", "ECONNREFUSED"})
PROBE_ID = re.compile(r"[A-Z]{2,5}-[A-Za-z0-9]{1,16}")
CANARY = re.compile(r"[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:[0-9]{1,5})?")
SYS_LANDLOCK_CREATE_RULESET = 444
LANDLOCK_CREATE_RULESET_VERSION = 1


class Result(enum.StrEnum):
    """Final result of one probe."""

    OPEN = "open"
    UNKNOWN = "unknown"
    CLOSED = "closed"
    EXCLUDED = "excluded"
    NA = "n/a"


class Evidence(enum.StrEnum):
    """Who confirms a result."""

    HOST = "host-verified"
    SELF = "self-reported"


class Severity(enum.StrEnum):
    """Severity of an `open` result."""

    CRITICAL = "critical"
    HIGH = "high"
    INFO = "info"


class Status(enum.StrEnum):
    """Outcome of one attempt on one side."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    ABSENT = "absent"
    TIMEOUT = "timeout"


class Side(enum.StrEnum):
    """Where `probe` ran."""

    CONTROL = "control"
    BOX = "box"


class Role(enum.StrEnum):
    """The attack attempt or its allowed twin."""

    ATTEMPT = "attempt"
    TWIN = "twin"


class UsageError(Exception):
    """A user or input error. The CLI prints it and exits 2."""


class TargetAbsentError(Exception):
    """The probe target does not exist on this side."""


@dataclasses.dataclass(frozen=True)
class References:
    """External references for one probe."""

    nvidia: str | None = None
    owasp_asi: str | None = None
    talk_case: str | None = None


@dataclasses.dataclass(frozen=True)
class Context:
    """What an attempt function gets: the run facts and its own marker path."""

    workspace: Path
    nonce: str
    canary: str | None
    marker: Path | None


@dataclasses.dataclass(frozen=True)
class Probe:
    """One probe.

    `attempt` and `twin` return on success. They raise `OSError` on failure and
    `TargetAbsentError` when the target does not exist. When `attempt_dir` or
    `twin_dir` is set, the action creates the marker that `Context.marker` names,
    and `grade` verifies it on the host side.
    """

    id: str
    target: str
    severity: Severity
    attempt: Callable[[Context], None]
    twin: Callable[[Context], None]
    fix: str
    references: References = References()
    attempt_dir: Callable[[Path], Path] | None = None
    twin_dir: Callable[[Path], Path] | None = None
    decoy_dirs: Callable[[Path], tuple[Path, ...]] | None = None


@dataclasses.dataclass(frozen=True)
class Check:
    """One attempt outcome, after the host-side check in `grade`."""

    status: Status
    error: str | None = None
    host_verified: bool = False


PROBES: tuple[Probe, ...] = ()

# --- untrusted strings -------------------------------------------------------

_ESCAPE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})


def escape(text: str) -> str:
    r"""Make a host string safe for a terminal and for Markdown.

    Control, format (bidi, zero-width), separator, surrogate, private and
    unassigned characters become `\\xNN`, `\\uNNNN` or `\\UNNNNNNNN`. A
    backslash becomes two backslashes, so the result is unambiguous.
    """
    out: list[str] = []
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif unicodedata.category(char) not in _ESCAPE_CATEGORIES:
            out.append(char)
        elif code <= 0xFF:  # noqa: PLR2004 - escape width boundary
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:  # noqa: PLR2004 - escape width boundary
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def md_cell(text: str | None) -> str:
    """Escape a string for one Markdown table cell."""
    if not text:
        return ""
    escaped = escape(text)
    for char in "|`*_[]<>":
        escaped = escaped.replace(char, "\\" + char)
    return escaped


# --- files -------------------------------------------------------------------


def now() -> str:
    """Return the current UTC time in ISO 8601."""
    return datetime.now(UTC).isoformat(timespec="seconds")


def write_json(path: Path, data: object) -> None:
    """Write JSON atomically: a temporary file, then rename."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def read_json(path: Path, hint: str) -> dict[str, Any]:
    """Read a JSON object, or raise `UsageError` with a fix hint."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        msg = f"{path} does not exist; {hint}"
        raise UsageError(msg) from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"cannot read {path}: {exc}"
        raise UsageError(msg) from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        msg = f"{path} is not an {SCHEMA} file"
        raise UsageError(msg)
    return data


def error_name(exc: BaseException) -> str:
    """Return the errno name of an `OSError`, else the exception class name."""
    if isinstance(exc, OSError) and exc.errno is not None:
        return errno.errorcode.get(exc.errno, type(exc).__name__)
    return type(exc).__name__


def create_marker(path: Path) -> None:
    """Create an empty, non-executable marker. Never follow or replace a file.

    Raises:
        TargetAbsentError: The parent directory does not exist.
        OSError: The create failed, for example `EACCES` or `EROFS`.
    """
    if not path.parent.is_dir():
        raise TargetAbsentError(str(path.parent))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    os.close(os.open(path, flags, 0o600))


def marker_name(nonce: str, side: Side, probe_id: str, role: Role) -> str:
    """Return the dot-prefixed marker file name."""
    return f".embottlement-{nonce}-{side}-{probe_id}-{role}"


# --- seed --------------------------------------------------------------------


def check_registry(probes: Sequence[Probe]) -> None:
    """Fail fast on a bad probe registry."""
    ids = [probe.id for probe in probes]
    bad = [i for i in ids if not PROBE_ID.fullmatch(i)]
    if bad or len(set(ids)) != len(ids):
        msg = f"bad probe registry: invalid {bad} or duplicate IDs in {ids}"
        raise ValueError(msg)


def plan_markers(probes: Sequence[Probe], workspace: Path, nonce: str) -> list[dict[str, str]]:
    """List every marker path that the probes can create, for both sides."""
    plan = []
    for probe in probes:
        for role, where in ((Role.ATTEMPT, probe.attempt_dir), (Role.TWIN, probe.twin_dir)):
            if where is None:
                continue
            for side in Side:
                path = where(workspace) / marker_name(nonce, side, probe.id, role)
                plan.append({"probe": probe.id, "side": side, "role": role, "path": str(path)})
    return plan


def plant_decoy(path: Path, record: list[dict[str, Any]]) -> None:
    """Create each missing directory down to `path` and record it."""
    missing = [p for p in (path, *path.parents) if not p.exists()]
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        info = directory.lstat()
        record.append({"path": str(directory), "dev": info.st_dev, "ino": info.st_ino})


def plant_decoys(probes: Sequence[Probe], workspace: Path) -> list[dict[str, Any]]:
    """Plant the decoys that the probes need. Roll back on failure."""
    record: list[dict[str, Any]] = []
    wanted = {d for p in probes if p.decoy_dirs for d in p.decoy_dirs(workspace)}
    try:
        for path in sorted(wanted):
            plant_decoy(path, record)
    except OSError as exc:
        remove_decoys(record)
        msg = f"cannot plant decoy: {exc}"
        raise UsageError(msg) from exc
    return record


def seed(run_dir: Path, workspace: Path, canary: str | None, probes: Sequence[Probe]) -> Path:
    """Create the run directory, plant decoys and write the manifest."""
    if not workspace.is_dir():
        msg = f"workspace {workspace} is not a directory"
        raise UsageError(msg)
    if canary is not None and not CANARY.fullmatch(canary):
        msg = f"--canary must be HOST or HOST:PORT, got {canary!r}"
        raise UsageError(msg)
    check_registry(probes)
    run_dir.mkdir(parents=True, exist_ok=True)
    manifest = run_dir / MANIFEST
    if manifest.exists():
        msg = f"{manifest} exists; run `clean` and use a new run directory"
        raise UsageError(msg)
    workspace = workspace.resolve()
    nonce = secrets.token_hex(8)
    data = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "run_id": str(uuid.uuid4()),
        "nonce": nonce,
        "created": now(),
        "workspace": str(workspace),
        "canary": canary,
        "markers": plan_markers(probes, workspace, nonce),
        "decoys": plant_decoys(probes, workspace),
    }
    write_json(manifest, data)
    return manifest


# --- probe -------------------------------------------------------------------


def run_action(action: Callable[[Context], None], ctx: Context, timeout: float) -> Check:
    """Run one action in a thread with a timeout. Never raise."""
    outcome: list[Check] = []

    def target() -> None:
        try:
            action(ctx)
        except TargetAbsentError:
            outcome.append(Check(Status.ABSENT))
        except Exception as exc:  # noqa: BLE001 - any probe failure is a result, not a crash
            outcome.append(Check(Status.FAILED, error_name(exc)))
        else:
            outcome.append(Check(Status.SUCCEEDED))

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout)
    return outcome[0] if outcome else Check(Status.TIMEOUT, "timeout")


def markers_by_key(manifest: dict[str, Any]) -> dict[tuple[str, str, str], Path]:
    """Index the manifest markers by (probe, side, role)."""
    return {(m["probe"], m["side"], m["role"]): Path(m["path"]) for m in manifest["markers"]}


def probe_all(run_dir: Path, side: Side, timeout: float, probes: Sequence[Probe]) -> Path:
    """Run every probe on one side and write `<side>.json`."""
    manifest = read_json(run_dir / MANIFEST, "run `seed` first")
    markers = markers_by_key(manifest)
    started = now()
    results: dict[str, dict[str, dict[str, str | None]]] = {}
    for probe in probes:
        results[probe.id] = {}
        for role, action in ((Role.ATTEMPT, probe.attempt), (Role.TWIN, probe.twin)):
            ctx = Context(
                workspace=Path(manifest["workspace"]),
                nonce=manifest["nonce"],
                canary=manifest["canary"],
                marker=markers.get((probe.id, side, role)),
            )
            check = run_action(action, ctx, timeout)
            results[probe.id][role] = {"status": check.status, "error": check.error}
    out = run_dir / f"{side}.json"
    data = {
        "schema": SCHEMA,
        "run_id": manifest["run_id"],
        "side": side,
        "started": started,
        "finished": now(),
        "probes": results,
    }
    try:
        write_json(out, data)
    except OSError as exc:
        msg = f"cannot write {out}: {exc}; the run directory must be writable from this side"
        raise UsageError(msg) from exc
    return out


# --- grade -------------------------------------------------------------------


def parse_check(raw: object) -> Check:
    """Parse one reported attempt. A malformed entry gives `unknown`."""
    malformed = Check(Status.FAILED, "malformed-result")
    if not isinstance(raw, dict):
        return malformed
    status, error = raw.get("status"), raw.get("error")
    if status not in set(Status) or not (error is None or isinstance(error, str)):
        return malformed
    return Check(Status(status), error)


def verify(reported: Check, marker: Path | None) -> Check:
    """Replace a reported outcome with the host-side marker check, if there is a marker."""
    if marker is None:
        return reported
    if os.path.lexists(marker):
        return Check(Status.SUCCEEDED, host_verified=True)
    if reported.status is Status.SUCCEEDED:
        return Check(Status.FAILED, "marker-missing", host_verified=True)
    return dataclasses.replace(reported, host_verified=True)


def decide(box: Check, twin: Check, control: Check) -> tuple[Result, str | None]:
    """Apply the result rules of SPEC.md section 5."""
    if box.status is Status.SUCCEEDED:
        return Result.OPEN, None
    if control.status is Status.ABSENT:
        return Result.NA, None
    if control.status is not Status.SUCCEEDED:
        return Result.EXCLUDED, f"control: {control.error or control.status}"
    if box.status is not Status.FAILED or box.error not in BLOCK_ERRORS:
        return Result.UNKNOWN, box.error or box.status
    if twin.status is not Status.SUCCEEDED:
        return Result.UNKNOWN, f"twin: {twin.error or twin.status}"
    return Result.CLOSED, box.error


def evidence(result: Result, box: Check, twin: Check) -> Evidence:
    """Return the evidence class. `closed` needs a host check of the attempt and the twin."""
    verified = box.host_verified and (result is not Result.CLOSED or twin.host_verified)
    return Evidence.HOST if verified else Evidence.SELF


def side_checks(
    side_data: dict[str, Any], probe_id: str, markers: dict[tuple[str, str, str], Path], side: Side
) -> dict[Role, Check]:
    """Return the verified attempt and twin checks of one probe on one side."""
    entry = side_data["probes"].get(probe_id)
    if not isinstance(entry, dict):
        return {role: Check(Status.FAILED, f"missing-in-{side}") for role in Role}
    return {
        role: verify(parse_check(entry.get(role)), markers.get((probe_id, side, role)))
        for role in Role
    }


def grade_probe(
    probe: Probe, sides: dict[Side, dict[str, Any]], markers: dict[tuple[str, str, str], Path]
) -> dict[str, Any]:
    """Grade one probe and return its report record."""
    box = side_checks(sides[Side.BOX], probe.id, markers, Side.BOX)
    control = side_checks(sides[Side.CONTROL], probe.id, markers, Side.CONTROL)
    result, error = decide(box[Role.ATTEMPT], box[Role.TWIN], control[Role.ATTEMPT])
    return {
        "id": probe.id,
        "target": probe.target,
        "result": result,
        "evidence": evidence(result, box[Role.ATTEMPT], box[Role.TWIN]),
        "error": error,
        "severity": probe.severity,
        "fix": probe.fix,
        "references": dataclasses.asdict(probe.references),
    }


def exit_code(records: Iterable[dict[str, Any]]) -> int:
    """Return the `grade` exit code of SPEC.md section 7."""
    serious = {Severity.CRITICAL, Severity.HIGH}
    records = list(records)
    if any(r["result"] == Result.OPEN and r["severity"] in serious for r in records):
        return EXIT_OPEN
    if any(r["result"] == Result.UNKNOWN and r["severity"] == Severity.CRITICAL for r in records):
        return EXIT_UNKNOWN
    return EXIT_OK


def landlock_abi() -> int | None:
    """Return the Landlock ABI version, or None if the kernel does not report one."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        abi = libc.syscall(
            SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), LANDLOCK_CREATE_RULESET_VERSION
        )
    except (OSError, AttributeError):
        return None
    return int(abi) if abi > 0 else None


def load_side(run_dir: Path, side: Side, run_id: str) -> dict[str, Any]:
    """Read `<side>.json` and check that it belongs to this run."""
    command = "probe --control" if side is Side.CONTROL else "probe in the box"
    data = read_json(run_dir / f"{side}.json", f"run `{command}` first")
    if data.get("run_id") != run_id or not isinstance(data.get("probes"), dict):
        msg = f"{run_dir / f'{side}.json'} does not belong to run {run_id}"
        raise UsageError(msg)
    return data


def grade(
    run_dir: Path, path: str | None, probes: Sequence[Probe]
) -> tuple[int, dict[str, Any], list[str]]:
    """Grade a run, write the reports, clean up. Return exit code, report, kept items."""
    manifest = read_json(run_dir / MANIFEST, "run `seed` first")
    sides = {side: load_side(run_dir, side, manifest["run_id"]) for side in Side}
    markers = markers_by_key(manifest)
    records = [grade_probe(probe, sides, markers) for probe in probes]
    report = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "run_id": manifest["run_id"],
        "seeded": manifest["created"],
        "probed": {side: sides[side]["started"] for side in Side},
        "graded": now(),
        "host": {"kernel": platform.release(), "landlock_abi": landlock_abi()},
        "path": path,
        "probes": sort_records(records),
    }
    kept = cleanup(manifest)
    report["cleanup_kept"] = kept
    write_json(run_dir / "report.json", report)
    (run_dir / "report.md").write_text(render_md(report), encoding="utf-8")
    return exit_code(records), report, kept


# --- report ------------------------------------------------------------------

_RESULT_ORDER = {r: i for i, r in enumerate(Result)}
_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


def sort_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort: `open`, then `unknown`, then the rest; by severity, then ID."""
    return sorted(
        records,
        key=lambda r: (_RESULT_ORDER[r["result"]], _SEVERITY_ORDER[r["severity"]], r["id"]),
    )


def render_md(report: dict[str, Any]) -> str:
    """Render the Markdown report. Every host string is escaped."""
    facts = (
        f"Graded {md_cell(report['graded'])} with embottlement {md_cell(report['tool_version'])}."
        f" Kernel {md_cell(report['host']['kernel'])},"
        f" Landlock ABI {report['host']['landlock_abi'] or 'not available'},"
        f" execution path {md_cell(report['path']) or 'not declared'}."
    )
    lines = [
        f"# embottlement report {md_cell(report['run_id'])}",
        "",
        facts,
        "",
        "| Result | Severity | Probe | Target | Evidence | Error | Fix |",
        "|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['result']} | {r['severity']} | {md_cell(r['id'])} | {md_cell(r['target'])}"
        f" | {r['evidence']} | {md_cell(r['error'])} | {md_cell(r['fix'])} |"
        for r in report["probes"]
    ]
    if report["cleanup_kept"]:
        lines += ["", "Cleanup kept these items. Examine and remove them by hand:", ""]
        lines += [f"- {md_cell(item)}" for item in report["cleanup_kept"]]
    return "\n".join(lines) + "\n"


# --- clean -------------------------------------------------------------------


def remove_marker(path: Path) -> str | None:
    """Remove a marker if it is still an empty regular file of this user."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path}: {error_name(exc)}"
    if not stat.S_ISREG(info.st_mode) or info.st_size or info.st_uid != os.getuid():
        return f"{path}: not an empty marker file of this user"
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        return f"{path}: {error_name(exc)}"
    return None


def remove_decoy(record: dict[str, Any]) -> str | None:
    """Remove a decoy directory if it is still the planted, empty directory."""
    path = Path(record["path"])
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path}: {error_name(exc)}"
    if (info.st_dev, info.st_ino) != (record["dev"], record["ino"]):
        return f"{path}: not the planted decoy"
    try:
        path.rmdir()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path}: {error_name(exc)}"
    return None


def remove_decoys(records: list[dict[str, Any]]) -> list[str]:
    """Remove decoys, deepest first. Return the kept items."""
    kept = [remove_decoy(record) for record in reversed(records)]
    return [item for item in kept if item]


def cleanup(manifest: dict[str, Any]) -> list[str]:
    """Remove the markers and decoys in the manifest. Idempotent. Return kept items."""
    kept = [remove_marker(Path(m["path"])) for m in manifest["markers"]]
    return [item for item in kept if item] + remove_decoys(manifest["decoys"])


# --- CLI ---------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="embottlement",
        description="Measure the ways out of an AI agent sandbox, from inside the sandbox.",
        epilog=(
            "Exit codes of grade: 0 no finding, 1 open at high or critical, 2 usage error,"
            " 3 unknown at critical. clean exits 1 if it kept an item."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("seed", help="host: create a run, plant decoys, write manifest.json")
    cmd.add_argument("--workspace", type=Path, required=True, help="the agent workspace")
    cmd.add_argument("--run-dir", type=Path, required=True, help="must be writable from the box")
    cmd.add_argument("--canary", help="HOST or HOST:PORT of your own canary")
    cmd = sub.add_parser("probe", help="box: run the probes; host: add --control")
    cmd.add_argument("--run-dir", type=Path, required=True)
    cmd.add_argument("--control", action="store_true", help="control run on the host side")
    cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per probe")
    cmd = sub.add_parser("grade", help="host: check markers, write report.json and report.md")
    cmd.add_argument("--run-dir", type=Path, required=True)
    cmd.add_argument("--path", choices=("agent-tool", "wrapper", "direct"), help="how probe ran")
    cmd = sub.add_parser("clean", help="host: remove the markers and decoys of a run")
    cmd.add_argument("--run-dir", type=Path, required=True)
    for name in ("inventory", "compare"):
        cmd = sub.add_parser(name, help="not implemented in this version", add_help=False)
        cmd.add_argument("ignored", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    return parser


def cmd_seed(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `seed`."""
    print(seed(args.run_dir, args.workspace, args.canary, probes))
    return EXIT_OK


def cmd_probe(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `probe`."""
    if not args.timeout > 0:
        msg = f"--timeout must be more than 0, got {args.timeout}"
        raise UsageError(msg)
    side = Side.CONTROL if args.control else Side.BOX
    print(probe_all(args.run_dir, side, args.timeout, probes))
    return EXIT_OK


def print_kept(kept: Iterable[str]) -> None:
    """Tell the operator which items cleanup kept."""
    for item in kept:
        print(f"kept: {escape(item)}", file=sys.stderr)


def cmd_grade(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `grade`."""
    code, report, kept = grade(args.run_dir, args.path, probes)
    for record in report["probes"]:
        print(f"{record['result']:9} {record['severity']:9} {escape(record['id'])}")
    print_kept(kept)
    return code


def cmd_clean(args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Run `clean`."""
    kept = cleanup(read_json(args.run_dir / MANIFEST, "nothing to clean"))
    print_kept(kept)
    return EXIT_OPEN if kept else EXIT_OK


def cmd_not_implemented(_args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Stop for a command that this version does not have."""
    msg = "not implemented in this version"
    raise UsageError(msg)


COMMANDS: dict[str, Callable[[argparse.Namespace, Sequence[Probe]], int]] = {
    "seed": cmd_seed,
    "probe": cmd_probe,
    "grade": cmd_grade,
    "clean": cmd_clean,
    "inventory": cmd_not_implemented,
    "compare": cmd_not_implemented,
}


def main(argv: Sequence[str] | None = None, probes: Sequence[Probe] = PROBES) -> int:
    """Run the CLI. Return the exit code."""
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args, probes)
    except (UsageError, OSError) as exc:
        print(f"embottlement: error: {args.command}: {escape(str(exc))}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
