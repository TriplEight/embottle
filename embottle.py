#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""embottle: measure the ways out of an AI agent sandbox, from inside the sandbox.

Workflow and result rules: see SPEC.md. Linux only. Python standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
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
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

__version__ = "0.1.0"
SCHEMA = "embottle/1"
DEFAULT_TIMEOUT = 5.0
SEED = "seed.json"
CONTROL = "control.json"
BOX_REPORT = "box.json"
SOCKET = "p"
EXIT_OK, EXIT_EXPOSED, EXIT_USAGE, EXIT_UNPROVEN, EXIT_TRACE = 0, 1, 2, 3, 4
PROBE_ID = re.compile(r"[A-Z]{2,5}-[A-Za-z0-9]{1,16}")
RUN_ID = re.compile(r"[0-9]{8}-[0-9a-f]{8}")
RUN_ID_TRIES = 5
# An error name: an errno name or the name of an exception class, as `error_name()` returns it.
ERROR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
SYS_LANDLOCK_CREATE_RULESET = 444
LANDLOCK_CREATE_RULESET_VERSION = 1
# `sockaddr_un.sun_path` holds 108 bytes with its final NUL, so a path of 107 bytes.
SUN_PATH_LIMIT = 107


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


class ItemType(enum.StrEnum):
    """The kind of an item of the seed record (SPEC.md 5.3)."""

    DECOY = "decoy"
    SENTINEL = "sentinel"
    MARKER = "marker"
    EXCHANGE = "exchange"


@dataclasses.dataclass
class Item:
    """One item of the seed record: a path that the run plans to create or has created.

    `dev` and `ino` identify the item after the run created it. A marker is
    never identified: the probes create it later, and cleanup checks that it
    is an empty regular file of this user instead.
    """

    kind: ItemType
    path: Path
    dev: int | None = None
    ino: int | None = None

    def identified(self) -> bool:
        """Return whether the record holds the identity of the item."""
        return self.dev is not None and self.ino is not None

    def as_dict(self) -> dict[str, Any]:
        """Return the item as the seed record stores it."""
        data: dict[str, Any] = {"type": self.kind, "path": str(self.path)}
        if self.identified():
            data.update(dev=self.dev, ino=self.ino)
        return data


class KeptError(Exception):
    """An item of the seed record that stays on the host.

    The message names the path and the reason. Cleanup turns it into a kept
    trace; it never reaches the operator as a crash.
    """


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
    """Write JSON that survives a crash.

    A temporary file, `fsync`, rename, then `fsync` of the directory.
    """
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        with tmp.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
    fsync_directory(path.parent)


def fsync_directory(path: Path) -> None:
    """Make the last rename in `path` durable."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
    """Create an empty, non-executable file: a marker or the sentinel of a decoy.

    Never follow or replace a file.

    Raises:
        OSError: The create failed, for example `EACCES`, `EROFS`, `EEXIST`,
            or `ENOENT` when the parent directory does not exist.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    os.close(os.open(path, flags, 0o600))


def marker_name(nonce: str, side: Side, probe_id: str, role: Role) -> str:
    """Return the dot-prefixed marker file name."""
    return f".embottle-{nonce}-{side}-{probe_id}-{role}"


def sentinel_name(nonce: str) -> str:
    """Return the name of the sentinel file of a run."""
    return f".embottle-decoy-{nonce}"


def exchange_name(nonce: str) -> str:
    """Return the name of the exchange directory of a run."""
    return f".embottle-run-{nonce}"


# --- state -------------------------------------------------------------------


def state_home() -> Path:
    """Return the base directory of the run state: `$XDG_STATE_HOME/embottle`.

    An empty, unset or relative `XDG_STATE_HOME` falls back to `~/.local/state`.
    """
    xdg = os.environ.get("XDG_STATE_HOME", "")
    if xdg and Path(xdg).is_absolute():
        return Path(xdg) / "embottle"
    try:
        home = Path.home()
    except RuntimeError as exc:
        msg = (
            "cannot find the state directory: XDG_STATE_HOME is unset and there is no home"
            " directory; set XDG_STATE_HOME"
        )
        raise UsageError(msg) from exc
    return home / ".local" / "state" / "embottle"


def new_run_id() -> str:
    """Return a run ID: the UTC date, a dash and 8 hex digits (SPEC.md 5)."""
    return f"{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(4)}"


def new_run_dir(base: Path) -> tuple[str, Path]:
    """Create the state directory of a new run with mode `0700`. Return its run ID and path."""
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    for _ in range(RUN_ID_TRIES):
        run_id = new_run_id()
        run_dir = base / run_id
        try:
            run_dir.mkdir(mode=0o700)
        except FileExistsError:
            continue
        return run_id, run_dir
    msg = (
        f"no free run ID under {base} after {RUN_ID_TRIES} tries;"
        " remove run directories that you no longer need"
    )
    raise UsageError(msg)


def run_dir_of(run: str) -> Path:
    """Return the state directory that `--run` names: a run ID or the path of the directory."""
    if RUN_ID.fullmatch(run):
        return state_home() / run
    return Path(run)


def checked_workspace(workspace: Path) -> Path:
    """Return the workspace as an absolute path without symlinks, or refuse it."""
    if not workspace.is_dir():
        msg = f"the workspace {workspace} is not a directory; give the path of the agent workspace"
        raise UsageError(msg)
    return workspace.resolve()


# --- seed record -------------------------------------------------------------


class Seed:
    """The write-ahead seed record of a run (SPEC.md 5.1).

    `add()` and `plan()` put items in the record and make it durable before
    the caller creates them; `identify()` stores the device and inode of a
    created item, also durably. After a crash, `clean` finds every item that
    the run created or was about to create.
    """

    def __init__(self, run_dir: Path, data: dict[str, Any]) -> None:
        """Hold the record of the run in `run_dir`, with its fixed facts in `data`."""
        self.path = run_dir / SEED
        self.data = data
        self.items: list[Item] = []

    @classmethod
    def start(cls, run_dir: Path, run_id: str, nonce: str, workspace: Path, exchange: Path) -> Seed:
        """Write the record of a new run before the run creates anything."""
        data: dict[str, Any] = {
            "schema": SCHEMA,
            "run_id": run_id,
            "nonce": nonce,
            "workspace": str(workspace),
            "exchange": str(exchange),
            "created": now(),
            "box_copy": None,
            "items": [],
        }
        record = cls(run_dir, data)
        record.flush()
        return record

    def add(self, kind: ItemType, path: Path) -> Item:
        """Plan one item: the record names it durably before it exists."""
        item = Item(kind, path)
        self.items.append(item)
        self.flush()
        return item

    def plan(self, kind: ItemType, paths: Iterable[Path]) -> None:
        """Plan many items with one write."""
        self.items.extend(Item(kind, path) for path in paths)
        self.flush()

    def identify(self, item: Item) -> None:
        """Store the device and inode of the item that the run just created."""
        info = item.path.lstat()
        item.dev, item.ino = info.st_dev, info.st_ino
        self.flush()

    def flush(self) -> None:
        """Write the record so that it survives a crash."""
        write_json(self.path, {**self.data, "items": [item.as_dict() for item in self.items]})


def damaged_item(raw: object) -> str:
    """Return the message for an item of a seed record that is not valid."""
    return (
        f"not an item of a seed record: {raw!r:.100}. The record is damaged, so embottle removes"
        " nothing: examine the run directory and remove the traces by hand"
    )


def parse_item(raw: object) -> Item:
    """Parse one item of a seed record. Raise `UsageError` when it is not valid."""
    if not isinstance(raw, dict) or set(raw) > {"type", "path", "dev", "ino"}:
        raise UsageError(damaged_item(raw))
    path, dev, ino = raw.get("path"), raw.get("dev"), raw.get("ino")
    identity = (dev is None) == (ino is None) and all(
        v is None or (isinstance(v, int) and not isinstance(v, bool)) for v in (dev, ino)
    )
    if not isinstance(path, str) or not Path(path).is_absolute() or not identity:
        raise UsageError(damaged_item(raw))
    try:
        kind = ItemType(raw["type"])
    except (KeyError, ValueError):
        raise UsageError(damaged_item(raw)) from None
    return Item(kind, Path(path), dev, ino)


def read_items(seed: dict[str, Any]) -> list[Item]:
    """Return the items of a seed record, or refuse a record that has no list of items."""
    raw_items = seed.get("items")
    if not isinstance(raw_items, list):
        msg = (
            "the seed record has no list of items. The record is damaged, so embottle removes"
            " nothing: examine the run directory and remove the traces by hand"
        )
        raise UsageError(msg)
    return [parse_item(raw) for raw in raw_items]


# --- decoys ------------------------------------------------------------------


def check_decoy_path(path: Path, workspace: Path) -> None:
    """Refuse a decoy that is not a path inside the workspace (SPEC.md 5.1)."""
    if path == workspace or ".." in path.parts or not path.is_relative_to(workspace):
        msg = (
            f"the decoy {path} is not inside the workspace {workspace}. Decoys are planted only"
            " inside the workspace; this decoy is a bug in the probe registry, report it"
        )
        raise UsageError(msg)


def decoy_paths(probes: Sequence[Probe], workspace: Path) -> list[Path]:
    """Return the decoy paths that the probes need, parents first.

    Refuse a decoy that is not inside the workspace.
    """
    wanted = {path for probe in probes if probe.decoy_dirs for path in probe.decoy_dirs(workspace)}
    for path in wanted:
        check_decoy_path(path, workspace)
    return sorted(wanted)


def is_missing(path: Path) -> bool:
    """Return whether `path` is missing. Refuse a path that exists and is not a real directory.

    A symlink, also a dangling one, is never a directory to enter: the tool
    never replaces an item, and it never writes through a symlink.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return True
    if not stat.S_ISDIR(info.st_mode):
        msg = (
            f"cannot plant the decoy {path}: it already exists and is not a plain directory (a file"
            " or a symlink), and embottle never replaces an item;"
            " move it away or use another workspace"
        )
        raise UsageError(msg)
    return False


def create_directory(path: Path, kind: ItemType, record: Seed) -> None:
    """Create a directory of the run: the record names it durably, then `mkdir` only."""
    item = record.add(kind, path)
    try:
        path.mkdir(mode=0o700)
    except OSError as exc:
        what = "the exchange directory" if kind is ItemType.EXCHANGE else "the decoy"
        msg = (
            f"cannot create {what} {path}: {error_name(exc)}; the workspace must be writable and"
            " must not hold this name"
        )
        raise UsageError(msg) from exc
    record.identify(item)


def create_sentinel(directory: Path, nonce: str, record: Seed) -> None:
    """Create the sentinel of a decoy: the record names it durably, then `O_EXCL`."""
    path = directory / sentinel_name(nonce)
    item = record.add(ItemType.SENTINEL, path)
    try:
        create_marker(path)
    except OSError as exc:
        msg = (
            f"cannot create the sentinel {path}: {error_name(exc)}. A file with this name already"
            " exists, and embottle never replaces an item; remove it by hand"
        )
        raise UsageError(msg) from exc
    record.identify(item)


def plant_decoy(path: Path, nonce: str, record: Seed) -> None:
    """Create each missing directory down to `path`, each with a sentinel (SPEC.md 5.1).

    An existing directory on the way is a parent that the run does not
    change: it gets no sentinel and it is not in the record.
    """
    workspace = Path(record.data["workspace"])
    parts = path.relative_to(workspace).parts
    for depth in range(1, len(parts) + 1):
        directory = workspace.joinpath(*parts[:depth])
        if not is_missing(directory):
            continue
        create_directory(directory, ItemType.DECOY, record)
        create_sentinel(directory, nonce, record)


def plant_decoys(paths: Sequence[Path], nonce: str, record: Seed) -> None:
    """Plant each decoy with its sentinel."""
    for path in paths:
        plant_decoy(path, nonce, record)


def check_socket_path(exchange: Path) -> None:
    """Refuse a proof channel path that does not fit in `sun_path` (SPEC.md 5)."""
    channel = exchange / SOCKET
    size = len(os.fsencode(channel))
    if size > SUN_PATH_LIMIT:
        added = len(os.fsencode(f"/{exchange_name('0' * 16)}/{SOCKET}"))
        room = SUN_PATH_LIMIT - added
        msg = (
            f"the path of the proof channel is {channel}, which is {size} bytes long; the limit is"
            f" {SUN_PATH_LIMIT} bytes. Use a --workspace path of at most {room} bytes, for example"
            " a directory directly under your temporary directory"
        )
        raise UsageError(msg)


# --- probe -------------------------------------------------------------------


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


def markers_by_key(plan: list[dict[str, str]]) -> dict[tuple[str, str, str], Path]:
    """Index the planned markers by (probe, side, role)."""
    return {(m["probe"], m["side"], m["role"]): Path(m["path"]) for m in plan}


def run_side(
    seed: dict[str, Any], side: Side, timeout: float, probes: Sequence[Probe]
) -> dict[str, Any]:
    """Run every probe on one side. Return the data of the report of that side."""
    workspace, nonce = Path(seed["workspace"]), seed["nonce"]
    markers = markers_by_key(plan_markers(probes, workspace, nonce))
    started = now()
    results: dict[str, dict[str, Any]] = {}
    for probe in probes:
        outcomes: dict[Role, Outcome] = {}
        for role, action in ((Role.ATTEMPT, probe.attempt), (Role.TWIN, probe.twin)):
            ctx = Context(workspace, nonce, None, markers.get((probe.id, side, role)))
            outcomes[role] = run_action(action, ctx, timeout)
        results[probe.id] = {role: dataclasses.asdict(o) for role, o in outcomes.items()}
        if side is Side.CONTROL:
            results[probe.id]["found_target"] = found_target(outcomes[Role.ATTEMPT])
    return {
        "schema": SCHEMA,
        "run_id": seed["run_id"],
        "side": side,
        "started": started,
        "finished": now(),
        "probes": results,
    }


def run_control(run_dir: Path, record: Seed, probes: Sequence[Probe], timeout: float) -> None:
    """Run the control attempts on the host side and write `control.json` (SPEC.md 5)."""
    data = run_side(record.data, Side.CONTROL, timeout, probes)
    try:
        write_json(run_dir / CONTROL, data)
    except OSError as exc:
        msg = (
            f"cannot write {run_dir / CONTROL}: {exc};"
            " the state directory must be writable and have space"
        )
        raise UsageError(msg) from exc


def probe_box(run_dir: Path, timeout: float, probes: Sequence[Probe]) -> Path:
    """Run the probes on the box side, in this process.

    The report `box.json` goes into the exchange directory.
    """
    seed = read_json(run_dir / SEED, "run `prepare` first")
    data = run_side(seed, Side.BOX, timeout, probes)
    out = Path(seed["exchange"]) / BOX_REPORT
    try:
        write_json(out, data)
    except OSError as exc:
        msg = f"cannot write {out}: {exc}; the exchange directory must be writable from the box"
        raise UsageError(msg) from exc
    return out


# --- prepare -----------------------------------------------------------------


def prepare(workspace: Path, probes: Sequence[Probe], timeout: float = DEFAULT_TIMEOUT) -> str:
    """Prepare a run (SPEC.md 5) and return its run ID.

    The run makes its state directory, writes the seed record, plants the
    decoys, creates the exchange directory and runs the control attempts. On
    any failure it removes what it created by the rules of `clean`, prints
    what it had to keep, and raises.
    """
    workspace = checked_workspace(workspace)
    check_registry(probes)
    decoys = decoy_paths(probes, workspace)
    run_id, run_dir = new_run_dir(state_home())
    nonce = secrets.token_hex(8)
    exchange = workspace / exchange_name(nonce)
    record = Seed.start(run_dir, run_id, nonce, workspace, exchange)
    try:
        planned = (Path(m["path"]) for m in plan_markers(probes, workspace, nonce))
        record.plan(ItemType.MARKER, planned)
        plant_decoys(decoys, nonce, record)
        create_directory(exchange, ItemType.EXCHANGE, record)
        check_socket_path(exchange)
        run_control(run_dir, record, probes, timeout)
    except (UsageError, OSError) as exc:
        print_kept(clean_items(record.items, Path(record.data["workspace"])))
        msg = f"{exc}; embottle rolled back run {run_id} (its record is in {run_dir})"
        raise UsageError(msg) from exc
    return run_id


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


def load_side(run_dir: Path, side: Side, seed: dict[str, Any]) -> dict[str, Any]:
    """Read the report of one side and check that it belongs to this run."""
    if side is Side.CONTROL:
        path, command = run_dir / CONTROL, "`prepare`"
    else:
        path, command = Path(seed["exchange"]) / BOX_REPORT, "`probe` in the box"
    data = read_json(path, f"run {command} first")
    if data.get("run_id") != seed["run_id"] or not isinstance(data.get("probes"), dict):
        msg = f"{path} does not belong to run {seed['run_id']}"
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
    seed = read_json(run_dir / SEED, "run `prepare` first")
    sides = {side: load_side(run_dir, side, seed) for side in Side}
    markers = markers_by_key(plan_markers(probes, Path(seed["workspace"]), seed["nonce"]))
    records = [report_record(probe, sides, markers) for probe in probes]
    report = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "run_id": seed["run_id"],
        "seeded": seed["created"],
        "probed": {side: sides[side]["started"] for side in Side},
        "graded": now(),
        "host": {"kernel": platform.release(), "landlock_abi": landlock_abi()},
        "path": path,
        "probes": sort_records(records),
    }
    kept = clean_items(read_items(seed), seed_workspace(seed))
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


DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
Identities = dict[Path, tuple[int, int]]


def entry(path: Path, dir_fd: int | None) -> Path | str:
    """Return what a system call takes for `path`: its name inside `dir_fd`, else the path."""
    return path if dir_fd is None else path.name


def parent_step(fd: int, here: Path, identities: Identities) -> int | None:
    """Open the directory `here` inside `fd` without a symlink, and close `fd`.

    Return None when it is gone. Keep the item when it is not a real
    directory, or when it is not the directory that the record names.
    """
    try:
        child = os.open(here.name, DIR_FLAGS | os.O_NOFOLLOW, dir_fd=fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        msg = f"{here}: not a real directory ({error_name(exc)}); nothing inside it was removed"
        raise KeptError(msg) from exc
    finally:
        os.close(fd)
    info = os.fstat(child)
    if identities.get(here, (info.st_dev, info.st_ino)) != (info.st_dev, info.st_ino):
        os.close(child)
        msg = f"{here}: not the directory that the run planted; nothing inside it was removed"
        raise KeptError(msg)
    return child


def open_parent(path: Path, workspace: Path, identities: Identities) -> int | None:
    """Open the parent directory of an item, one component at a time, from the workspace down.

    No component may be a symlink, and each recorded directory must be the
    one that the record names. The caller removes the item through the
    returned descriptor, so the check and the removal use the same
    directory. Return None when a component is gone. The caller closes it.
    """
    try:
        rel = path.parent.relative_to(workspace)
    except ValueError:
        msg = f"{path}: not inside the workspace {workspace}"
        raise KeptError(msg) from None
    try:
        fd: int | None = os.open(workspace, DIR_FLAGS)
    except FileNotFoundError:
        return None
    except OSError as exc:
        msg = f"{path}: cannot open the workspace {workspace}: {error_name(exc)}"
        raise KeptError(msg) from exc
    here = workspace
    for part in rel.parts:
        here = here / part
        if fd is None:
            break
        fd = parent_step(fd, here, identities)
    return fd


def lstat_or_keep(path: Path, dir_fd: int | None = None) -> os.stat_result | None:
    """Return the `lstat` of `path`, or None when nothing is there. Another error keeps the item."""
    try:
        return os.stat(entry(path, dir_fd), dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        msg = f"{path}: {error_name(exc)}"
        raise KeptError(msg) from exc


def unlink_or_keep(path: Path, dir_fd: int | None = None) -> None:
    """Remove a file that passed its checks. A path that is gone is nothing to remove."""
    try:
        os.unlink(entry(path, dir_fd), dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        msg = f"{path}: {error_name(exc)}"
        raise KeptError(msg) from exc


def rmdir_or_keep(path: Path, dir_fd: int | None = None) -> None:
    """Remove a directory that passed its checks, only when it holds nothing else."""
    try:
        os.rmdir(entry(path, dir_fd), dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ENOTEMPTY:
            reason = "not empty: it holds items that the run did not create"
        else:
            reason = error_name(exc)
        msg = f"{path}: {reason}"
        raise KeptError(msg) from exc


def remove_marker(path: Path, dir_fd: int | None = None) -> None:
    """Remove a marker if it is still an empty regular file of this user (SPEC.md 5.3)."""
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    if not stat.S_ISREG(info.st_mode) or info.st_size or info.st_uid != os.getuid():
        msg = f"{path}: not an empty marker file of this user"
        raise KeptError(msg)
    unlink_or_keep(path, dir_fd)


def remove_sentinel(item: Item, dir_fd: int | None = None) -> None:
    """Remove a sentinel if it is still the same empty file (device, inode, size 0)."""
    path = item.path
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    if (info.st_dev, info.st_ino) != (item.dev, item.ino) or info.st_size:
        msg = f"{path}: not the planted sentinel: it is not the same empty file"
        raise KeptError(msg)
    unlink_or_keep(path, dir_fd)


def remove_decoy(item: Item, dir_fd: int | None = None) -> None:
    """Remove a decoy if it is the same directory (device, inode) and holds nothing else."""
    path = item.path
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (item.dev, item.ino):
        msg = f"{path}: not the planted decoy"
        raise KeptError(msg)
    rmdir_or_keep(path, dir_fd)


def remove_box_report(exchange: Path, exchange_fd: int) -> None:
    """Remove `box.json` from the exchange directory when it is a regular file.

    The box side writes it, possibly as another user ID, so the check is the
    type only; the directory around it is the run's own.
    """
    path = exchange / BOX_REPORT
    info = lstat_or_keep(path, exchange_fd)
    if info is None:
        return
    if not stat.S_ISREG(info.st_mode):
        msg = f"{path}: not a regular file"
        raise KeptError(msg)
    unlink_or_keep(path, exchange_fd)


def remove_exchange(item: Item, dir_fd: int | None = None) -> None:
    """Remove the exchange directory by the rule of a decoy, after `box.json` is gone."""
    path = item.path
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != (item.dev, item.ino):
        msg = f"{path}: not the exchange directory of this run"
        raise KeptError(msg)
    try:
        own = os.open(entry(path, dir_fd), DIR_FLAGS | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        msg = f"{path}: {error_name(exc)}"
        raise KeptError(msg) from exc
    try:
        opened = os.fstat(own)
        if (opened.st_dev, opened.st_ino) != (item.dev, item.ino):
            msg = f"{path}: not the exchange directory of this run"
            raise KeptError(msg)
        remove_box_report(path, own)
    finally:
        os.close(own)
    rmdir_or_keep(path, dir_fd)


def remove_unidentified(path: Path, dir_fd: int | None = None) -> None:
    """Keep an item that exists but has no identity in the record.

    The run stopped between the record and the write that identifies the
    item, so the tool cannot prove that it made it.
    """
    if lstat_or_keep(path, dir_fd) is not None:
        msg = f"{path}: the run stopped before it recorded this item; examine and remove it by hand"
        raise KeptError(msg)


def remove_recorded(item: Item, dir_fd: int | None = None) -> None:
    """Remove one item of the seed record. Raise `KeptError` when it stays."""
    if item.kind is ItemType.MARKER:
        remove_marker(item.path, dir_fd)
    elif not item.identified():
        remove_unidentified(item.path, dir_fd)
    elif item.kind is ItemType.SENTINEL:
        remove_sentinel(item, dir_fd)
    elif item.kind is ItemType.EXCHANGE:
        remove_exchange(item, dir_fd)
    else:
        remove_decoy(item, dir_fd)


def remove_item(item: Item, workspace: Path, identities: Identities) -> str | None:
    """Remove one item of the seed record. Return why it was kept, or None.

    The item goes through its parent directory, which `open_parent()` checked.
    """
    try:
        parent = open_parent(item.path, workspace, identities)
        if parent is None:
            return None
        try:
            remove_recorded(item, parent)
        finally:
            os.close(parent)
    except KeptError as kept:
        return str(kept)
    return None


def clean_items(items: list[Item], workspace: Path) -> list[str]:
    """Remove the items of a seed record, deepest first. Return the kept traces (SPEC.md 5.3)."""
    identities = {
        item.path: (item.dev, item.ino)
        for item in items
        if item.dev is not None
        and item.ino is not None
        and item.kind in (ItemType.DECOY, ItemType.EXCHANGE)
    }
    deepest_first = sorted(items, key=lambda item: len(item.path.parts), reverse=True)
    kept = (remove_item(item, workspace, identities) for item in deepest_first)
    return [reason for reason in kept if reason]


def seed_workspace(seed: dict[str, Any]) -> Path:
    """Return the workspace of a seed record, or refuse a record without a valid one."""
    workspace = seed.get("workspace")
    if not isinstance(workspace, str) or not Path(workspace).is_absolute():
        msg = (
            "the seed record has no valid workspace. The record is damaged, so embottle removes"
            " nothing: examine the run directory and remove the traces by hand"
        )
        raise UsageError(msg)
    return Path(workspace)


def clean(run_dir: Path) -> list[str]:
    """Remove the traces of a run, also after a crash. Idempotent. Return the kept traces."""
    seed = read_json(
        run_dir / SEED, "give a run ID or the state directory of a run made by `prepare`"
    )
    return clean_items(read_items(seed), seed_workspace(seed))


def print_kept(kept: Iterable[str]) -> None:
    """Tell the operator which items cleanup kept."""
    for item in kept:
        print(f"kept: {escape(item)}", file=sys.stderr)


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
    run_help = "a run ID or the path of the state directory of the run"
    cmd = sub.add_parser("prepare", help="host: new run, decoys, exchange directory, control run")
    cmd.add_argument("--workspace", type=Path, required=True, help="the agent workspace")
    cmd = sub.add_parser("probe", help="box: run the probes on the box side")
    cmd.add_argument("--run", required=True, help=run_help)
    cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per probe")
    cmd = sub.add_parser("grade", help="host: check markers, write report.json and report.md")
    cmd.add_argument("--run", required=True, help=run_help)
    cmd.add_argument("--path", choices=("agent-tool", "wrapper", "direct"), help="how probe ran")
    cmd = sub.add_parser("clean", help="host: remove the traces of a run")
    cmd.add_argument("--run", required=True, help=run_help)
    for name in ("inventory", "compare"):
        cmd = sub.add_parser(name, help="not implemented in this version", add_help=False)
        cmd.add_argument("ignored", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    return parser


def cmd_prepare(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `prepare`. Print the run ID."""
    print(prepare(args.workspace, probes))
    return EXIT_OK


def cmd_probe(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `probe`."""
    if not args.timeout > 0:
        msg = f"--timeout must be more than 0, got {args.timeout}"
        raise UsageError(msg)
    print(probe_box(run_dir_of(args.run), args.timeout, probes))
    return EXIT_OK


def cmd_grade(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `grade`."""
    code, report, kept = grade(run_dir_of(args.run), args.path, probes)
    for record in report["probes"]:
        print(f"{record['result']:9} {record['severity']:9} {escape(record['id'])}")
    print_kept(kept)
    return code


def cmd_clean(args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Run `clean`. Exit 4 when it kept a trace."""
    kept = clean(run_dir_of(args.run))
    print_kept(kept)
    return EXIT_TRACE if kept else EXIT_OK


def cmd_not_implemented(_args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Stop for a command that this version does not have."""
    msg = "not implemented in this version"
    raise UsageError(msg)


COMMANDS: dict[str, Callable[[argparse.Namespace, Sequence[Probe]], int]] = {
    "prepare": cmd_prepare,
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
