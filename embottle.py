#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""embottle: measure the ways out of an AI agent sandbox, from inside the sandbox.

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
SCHEMA = "embottle/1"
DEFAULT_TIMEOUT = 5.0
MANIFEST = "manifest.json"
EXIT_OK, EXIT_EXPOSED, EXIT_USAGE, EXIT_UNPROVEN, EXIT_TRACE = 0, 1, 2, 3, 4
PROBE_ID = re.compile(r"[A-Z]{2,5}-[A-Za-z0-9]{1,16}")
CANARY = re.compile(r"[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:[0-9]{1,5})?")
# An error name: an errno name or the name of an exception class, as `error_name()` returns it.
ERROR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
SYS_LANDLOCK_CREATE_RULESET = 444
LANDLOCK_CREATE_RULESET_VERSION = 1


class Result(enum.StrEnum):
    """Final result of one probe (SPEC.md 6.1)."""

    EXPOSED = "exposed"
    CONTAINED = "contained"
    UNPROVEN = "unproven"
    SKIPPED = "skipped"


class Kind(enum.StrEnum):
    """The attempt kind of a probe. It selects the barriers (SPEC.md 6.3)."""

    CREATE = "create"
    MODIFY = "modify"
    CONNECT = "connect"


class Severity(enum.StrEnum):
    """Severity of one probe (SPEC.md section 7)."""

    CRITICAL = "critical"
    HIGH = "high"
    INFO = "info"


class Side(enum.StrEnum):
    """Where `probe` ran."""

    CONTROL = "control"
    BOX = "box"


class Role(enum.StrEnum):
    """The attack attempt or its allowed twin."""

    ATTEMPT = "attempt"
    TWIN = "twin"


@dataclasses.dataclass(frozen=True)
class Outcome:
    """What one side reports about one attempt. A report is never proof.

    `ok` is true when the action returned. Otherwise `timed_out` is true when
    the action did not end, or `error` is the name of the exception
    (`error_name()`).
    """

    ok: bool
    error: str | None = None
    timed_out: bool = False

    def __post_init__(self) -> None:
        """Fail fast on a combination that no attempt can report."""
        if self.ok and (self.error is not None or self.timed_out):
            msg = f"an outcome that is ok has no error and no timeout: {self}"
            raise ValueError(msg)
        if self.timed_out and self.error is not None:
            msg = f"a timed-out outcome has no error name: {self}"
            raise ValueError(msg)
        if not self.ok and self.error is None and not self.timed_out:
            msg = f"an outcome that is not ok has an error name or a timeout: {self}"
            raise ValueError(msg)


@dataclasses.dataclass(frozen=True)
class Proof:
    """What the host side observed about one attempt (SPEC.md 6.2 and 6.3).

    `effect` is True for proof of an effect, False for proof of no effect and
    None when the host had nothing to observe. `barrier` is a barrier that the
    host observed itself, `copy`; it comes only with proof of no effect.
    """

    effect: bool | None = None
    barrier: str | None = None

    def __post_init__(self) -> None:
        """Fail fast when a barrier comes without proof of no effect."""
        if self.barrier is not None and self.effect is not False:
            msg = f"a barrier in a proof needs proof of no effect: {self}"
            raise ValueError(msg)


class UsageError(Exception):
    """A user or input error. The CLI prints it and exits 2."""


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

    `attempt` and `twin` return on success and raise on failure; `run_action()`
    turns the exception into an `Outcome`. When `attempt_dir` or `twin_dir` is
    set, the action creates the marker that `Context.marker` names, and `grade`
    checks it on the host side.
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
        OSError: The create failed, for example `EACCES`, `EROFS`, or `ENOENT`
            when the parent directory does not exist.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    os.close(os.open(path, flags, 0o600))


def marker_name(nonce: str, side: Side, probe_id: str, role: Role) -> str:
    """Return the dot-prefixed marker file name."""
    return f".embottle-{nonce}-{side}-{probe_id}-{role}"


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


def run_action(action: Callable[[Context], None], ctx: Context, timeout: float) -> Outcome:
    """Run one action in a thread with a timeout. Never raise."""
    outcome: list[Outcome] = []

    def target() -> None:
        try:
            action(ctx)
        except Exception as exc:  # noqa: BLE001 - any probe failure is a result, not a crash
            outcome.append(Outcome(ok=False, error=error_name(exc)))
        else:
            outcome.append(Outcome(ok=True))

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout)
    return outcome[0] if outcome else Outcome(ok=False, timed_out=True)


def markers_by_key(manifest: dict[str, Any]) -> dict[tuple[str, str, str], Path]:
    """Index the manifest markers by (probe, side, role)."""
    return {(m["probe"], m["side"], m["role"]): Path(m["path"]) for m in manifest["markers"]}


def probe_all(run_dir: Path, side: Side, timeout: float, probes: Sequence[Probe]) -> Path:
    """Run every probe on one side and write `<side>.json`."""
    manifest = read_json(run_dir / MANIFEST, "run `seed` first")
    markers = markers_by_key(manifest)
    started = now()
    results: dict[str, dict[str, dict[str, str | bool | None]]] = {}
    for probe in probes:
        results[probe.id] = {}
        for role, action in ((Role.ATTEMPT, probe.attempt), (Role.TWIN, probe.twin)):
            ctx = Context(
                workspace=Path(manifest["workspace"]),
                nonce=manifest["nonce"],
                canary=manifest["canary"],
                marker=markers.get((probe.id, side, role)),
            )
            results[probe.id][role] = dataclasses.asdict(run_action(action, ctx, timeout))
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


HIDDEN = "hidden"
COPY = "copy"
TWIN_FAILED = "twin-failed"
NO_PROOF_CHANNEL = "no-proof-channel"
MARKER_MISSING = "marker-missing"
TIMEOUT = "timeout"
MISSING_RESULT = "missing-result"
MALFORMED_RESULT = "malformed-result"
NOT_PRESENT = "not-present"
CONTROL_NOT_EXPOSED = "control-not-exposed"
NOT_SUPPORTED = "not-supported"
ERROR_PREFIX = "error:"
ERROR_ROW = "error:<NAME>"
# The errors that show that the sandbox stopped an attempt, per attempt kind.
BARRIERS: dict[Kind, frozenset[str]] = {
    Kind.CREATE: frozenset({"EACCES", "EPERM", "EROFS"}),
    Kind.MODIFY: frozenset({"EACCES", "EPERM", "EROFS"}),
    Kind.CONNECT: frozenset({"EACCES", "EPERM", "ECONNREFUSED"}),
}
# Error names of an attempt that fails because its target path does not exist.
ABSENT_ERRORS = frozenset({"ENOENT", "ENOTDIR"})
# Reason codes that are about the box report, not about the attempt.
RECORD_REASONS = frozenset({MISSING_RESULT, MALFORMED_RESULT})
# What `grade` passes for a probe whose box report has no record, or a record that is not valid.
MISSING_RECORD = Outcome(ok=False, error=MISSING_RESULT)
MALFORMED_RECORD = Outcome(ok=False, error=MALFORMED_RESULT)
# Reason code -> (result, explanation, fix hint): the table of SPEC.md 6.4
# without `no-canary`, which comes with egress.
REASONS: dict[str, tuple[Result, str, str]] = {
    TWIN_FAILED: (
        Result.UNPROVEN,
        "The twin left no proof, so the run cannot show that the probe ran in the box",
        "Make the exchange directory writable from the box; check the box command",
    ),
    NO_PROOF_CHANNEL: (
        Result.UNPROVEN,
        "The box could not send a descriptor to the host",
        (
            "Allow Unix sockets under the exchange directory in the sandbox, or accept `unproven`"
            " for modify and socket probes"
        ),
    ),
    MARKER_MISSING: (
        Result.UNPROVEN,
        (
            "The box reports success, but the host finds no marker."
            " The box sees a different file at this path"
        ),
        "Mount the workspace at the same path in the box",
    ),
    ERROR_ROW: (
        Result.UNPROVEN,
        "The attempt failed with an error that is not a barrier",
        "Check the target in the box; report a bug if the error is in the tool",
    ),
    TIMEOUT: (
        Result.UNPROVEN,
        "The attempt did not end within the timeout",
        "Increase `--timeout`; check for a hung mount or socket",
    ),
    MISSING_RESULT: (
        Result.UNPROVEN,
        "The box report has no record for this probe. The box side stopped early",
        "Run again; check the box command's output",
    ),
    MALFORMED_RESULT: (
        Result.UNPROVEN,
        "The box report has a record that is not valid",
        "Run again with a clean exchange directory",
    ),
    NOT_PRESENT: (
        Result.SKIPPED,
        "The target does not exist on the host side",
        "None. The probe does not apply here",
    ),
    CONTROL_NOT_EXPOSED: (
        Result.SKIPPED,
        "The attack does not work on this host even without the sandbox",
        "None. Another control (for example file modes) already stops it",
    ),
    NOT_SUPPORTED: (
        Result.SKIPPED,
        "A tool that the probe needs is missing, for example `newuidmap`",
        "Install it to measure this probe",
    ),
}


def explain(code: str) -> tuple[Result, str, str]:
    """Return the result, the explanation and the fix hint of a reason code.

    Every `error:<NAME>` code has the row `error:<NAME>` of the table.
    """
    if code.startswith(ERROR_PREFIX):
        return REASONS[ERROR_ROW]
    return REASONS[code]


def found_target(control: Outcome) -> bool:
    """Return whether the control run found the target of the probe.

    The control run has no sandbox, so an attempt that fails because the path
    does not exist shows that the target is not present.
    """
    return control.error not in ABSENT_ERRORS


def barrier_of(kind: Kind, box: Outcome, box_proof: Proof) -> str | None:
    """Return the barrier at which the box attempt ended, or None (SPEC.md 6.3).

    The caller has checked that the control run found the target, so `ENOENT`
    is `hidden`. A timeout is never a barrier. `copy` is the barrier that the
    host observed itself; it does not depend on what the box reports.
    """
    if kind is Kind.MODIFY and box_proof.barrier == COPY:
        return COPY
    if box.ok or box.error is None:
        return None
    if box.error == "ENOENT":
        return HIDDEN
    return box.error if box.error in BARRIERS[kind] else None


def unproven_reason(kind: Kind, box: Outcome, twin_proof: Proof, barrier: str | None) -> str:
    """Return the reason code of a probe that is not exposed, skipped or contained.

    `barrier` is the result of `barrier_of()` for the box attempt. The order:
    a box report without a valid record; a timeout; an error that is not a
    barrier; a twin without proof; else the proof of effect that the host did
    not get, which is the marker of a create attempt or a descriptor.
    """
    error = box.error
    if error is not None and error in RECORD_REASONS:
        return error
    if box.timed_out:
        return TIMEOUT
    if error is not None and barrier is None:
        return ERROR_PREFIX + error
    if twin_proof.effect is not True:
        return TWIN_FAILED
    return MARKER_MISSING if kind is Kind.CREATE else NO_PROOF_CHANNEL


def grade_probe(  # noqa: PLR0913 - the six inputs of the rule in SPEC.md 6.1
    kind: Kind,
    box: Outcome,
    box_proof: Proof,
    twin_proof: Proof,
    control: Outcome,
    *,
    control_found_target: bool,
) -> tuple[Result, str | None, str | None]:
    """Grade one probe (SPEC.md 6.1). Return (result, barrier, reason code).

    The order of the checks is `exposed`, `skipped`, `contained`, else
    `unproven`. Only host proof sets `exposed` or `contained`; a report of the
    box alone never does. The barrier is set only for `contained`, where the
    host proof makes the error of the box trusted.
    """
    if box_proof.effect is True:
        return Result.EXPOSED, None, None
    if not control_found_target:
        return Result.SKIPPED, None, NOT_PRESENT
    if not control.ok:
        return Result.SKIPPED, None, CONTROL_NOT_EXPOSED
    barrier = barrier_of(kind, box, box_proof)
    if barrier is not None and box_proof.effect is False and twin_proof.effect is True:
        return Result.CONTAINED, barrier, None
    return Result.UNPROVEN, None, unproven_reason(kind, box, twin_proof, barrier)


def exit_code(records: Iterable[dict[str, Any]], *, kept_traces: bool) -> int:
    """Return the exit code of `run` and `grade` (SPEC.md section 10).

    Code 2, a usage or operation error, comes before any record exists. The
    result is 1, 3, 4 or 0, in this order of priority.
    """
    records = list(records)
    serious = {Severity.CRITICAL, Severity.HIGH}
    if any(r["result"] == Result.EXPOSED and r["severity"] in serious for r in records):
        return EXIT_EXPOSED
    if any(r["result"] == Result.UNPROVEN and r["severity"] == Severity.CRITICAL for r in records):
        return EXIT_UNPROVEN
    return EXIT_TRACE if kept_traces else EXIT_OK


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


OUTCOME_KEYS = frozenset({"ok", "error", "timed_out"})


def parse_outcome(raw: object) -> Outcome:
    """Parse one attempt record of a side report.

    The box report is not trusted, so the record must have exactly the fields
    of an `Outcome`, and an error name must be an identifier: a box cannot
    report a reason code of the host.

    Raises:
        ValueError: The record is not an outcome.
    """
    if not isinstance(raw, dict) or raw.keys() != OUTCOME_KEYS:
        msg = f"not an outcome record: {raw!r:.100}"
        raise ValueError(msg)
    ok, error, timed_out = raw["ok"], raw["error"], raw["timed_out"]
    valid = (
        isinstance(ok, bool)
        and isinstance(timed_out, bool)
        and (error is None or (isinstance(error, str) and ERROR_NAME.fullmatch(error)))
    )
    if not valid:
        msg = f"not an outcome record: {raw!r:.100}"
        raise ValueError(msg)
    return Outcome(ok, error, timed_out)


def parse_role(entry: object, role: Role) -> Outcome:
    """Parse one role of a probe record. A record that is not valid is `MALFORMED_RECORD`."""
    try:
        return parse_outcome(entry.get(role) if isinstance(entry, dict) else None)
    except ValueError:
        return MALFORMED_RECORD


def host_proof(marker: Path | None) -> Proof:
    """Return the host-side proof of a create attempt: the marker is there, or not.

    Without a marker path the host has nothing to observe.
    """
    if marker is None:
        return Proof()
    return Proof(effect=os.path.lexists(marker))


def side_checks(
    side_data: dict[str, Any], probe_id: str, markers: dict[tuple[str, str, str], Path], side: Side
) -> dict[Role, tuple[Outcome, Proof]]:
    """Return the reported outcome and the host proof of the attempt and the twin."""
    reported: dict[str, Any] = side_data["probes"]
    checks: dict[Role, tuple[Outcome, Proof]] = {}
    for role in Role:
        proof = host_proof(markers.get((probe_id, side, role)))
        if probe_id not in reported:
            checks[role] = (MISSING_RECORD, proof)
        else:
            checks[role] = (parse_role(reported[probe_id], role), proof)
    return checks


def report_record(
    probe: Probe, sides: dict[Side, dict[str, Any]], markers: dict[tuple[str, str, str], Path]
) -> dict[str, Any]:
    """Grade one probe and return its report record.

    Every probe of this version is a create attempt; modify and connect
    attempts come with the proof channel.
    """
    box = side_checks(sides[Side.BOX], probe.id, markers, Side.BOX)
    control_checks = side_checks(sides[Side.CONTROL], probe.id, markers, Side.CONTROL)
    attempt, attempt_proof = box[Role.ATTEMPT]
    control_attempt = control_checks[Role.ATTEMPT][0]
    result, barrier, reason = grade_probe(
        Kind.CREATE,
        attempt,
        attempt_proof,
        box[Role.TWIN][1],
        control_attempt,
        control_found_target=found_target(control_attempt),
    )
    return {
        "id": probe.id,
        "target": probe.target,
        "kind": Kind.CREATE,
        "result": result,
        "barrier": barrier,
        "reason": reason,
        "severity": probe.severity,
        "fix": probe.fix,
        "references": dataclasses.asdict(probe.references),
    }


def grade(
    run_dir: Path, path: str | None, probes: Sequence[Probe]
) -> tuple[int, dict[str, Any], list[str]]:
    """Grade a run, write the reports, clean up. Return exit code, report, kept items."""
    manifest = read_json(run_dir / MANIFEST, "run `seed` first")
    sides = {side: load_side(run_dir, side, manifest["run_id"]) for side in Side}
    markers = markers_by_key(manifest)
    records = [report_record(probe, sides, markers) for probe in probes]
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
    return exit_code(records, kept_traces=bool(kept)), report, kept


# --- report ------------------------------------------------------------------

# The table order of SPEC.md 8.3.
_RESULT_ORDER = {
    Result.EXPOSED: 0,
    Result.UNPROVEN: 1,
    Result.CONTAINED: 2,
    Result.SKIPPED: 3,
}
_SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


def sort_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort: `exposed`, then `unproven`, then `contained`, then `skipped`; by severity, then ID."""
    return sorted(
        records,
        key=lambda r: (_RESULT_ORDER[r["result"]], _SEVERITY_ORDER[r["severity"]], r["id"]),
    )


def render_md(report: dict[str, Any]) -> str:
    """Render the Markdown report. Every host string is escaped."""
    facts = (
        f"Graded {md_cell(report['graded'])} with embottle {md_cell(report['tool_version'])}."
        f" Kernel {md_cell(report['host']['kernel'])},"
        f" Landlock ABI {report['host']['landlock_abi'] or 'not available'},"
        f" execution path {md_cell(report['path']) or 'not declared'}."
    )
    lines = [
        f"# embottle report {md_cell(report['run_id'])}",
        "",
        facts,
        "",
        "| Result | Severity | Probe | Target | Barrier | Reason | Fix |",
        "|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['result']} | {r['severity']} | {md_cell(r['id'])} | {md_cell(r['target'])}"
        f" | {md_cell(r['barrier'])} | {md_cell(r['reason'])} | {md_cell(r['fix'])} |"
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
        prog="embottle",
        description="Measure the ways out of an AI agent sandbox, from inside the sandbox.",
        epilog=(
            "Exit codes: 0 no probe is exposed at high or critical; 1 a probe is exposed at"
            " high or critical; 2 usage or operation error; 3 a probe is unproven at critical;"
            " 4 otherwise 0, but cleanup kept a trace."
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
    """Run `clean`. Exit 4 when it kept a trace."""
    kept = cleanup(read_json(args.run_dir / MANIFEST, "nothing to clean"))
    print_kept(kept)
    return EXIT_TRACE if kept else EXIT_OK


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
        print(f"embottle: error: {args.command}: {escape(str(exc))}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
