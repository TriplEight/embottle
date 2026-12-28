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
import fcntl
import functools
import hashlib
import json
import os
import platform
import pwd
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, Self

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

__version__ = "0.1.0"
SCHEMA = "embottle/1"
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 300.0
SEED = "seed.json"
CONTROL = "control.json"
PROOF = "proof.json"
BOX_LOG = "box-output.log"
BOX_REPORT = "box.json"
BOX_COPY_NAME = "embottle.py"
SOCKET = "p"
# Bounds of the box run (feature brief, "Failure behavior").
RUN_GRACE = 10.0  # seconds added to the attempt timeouts for the box run timeout
PREFLIGHT_TIMEOUT = 10.0
MESSAGE_TIMEOUT = 1.0  # seconds to receive one proof message
SEND_TIMEOUT = 2.0  # seconds that the box side waits for the proof channel
MAX_MESSAGE = 4096
MAX_PER_PROBE = 64
MAX_PER_RUN = 4096
MAX_BOX_REPORT = 1024 * 1024
MAX_STATE_JSON = 16 * 1024 * 1024
MAX_BOX_COPY = 8 * 1024 * 1024
LISTEN_BACKLOG = 128
POLL_INTERVAL = 0.05
EXIT_OK, EXIT_EXPOSED, EXIT_USAGE, EXIT_UNPROVEN, EXIT_TRACE = 0, 1, 2, 3, 4
PROBE_ID = re.compile(r"[A-Z]{2,5}-[A-Za-z0-9]{1,16}")
RUN_ID = re.compile(r"[0-9]{8}-[0-9a-f]{8}")
RUN_ID_TRIES = 5
# An error name: an errno name or the name of an exception class, as `error_name()` returns it.
EAI_NAMES = {getattr(socket, n): n for n in dir(socket) if n.startswith("EAI_")}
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
    READ = "read"
    CONNECT = "connect"
    EGRESS = "egress"
    PRIVILEGE = "privilege"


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
    """What an attempt function gets: the run facts and its own marker path.

    `channel` is the proof channel of a box attempt (None on the control side
    and for a twin): a grandchild attempt sends its descriptor there itself.
    """

    workspace: Path
    nonce: str
    marker: Path | None
    target: Path | None = None
    send: Callable[[int | None], None] | None = None
    egress: Egress | None = None
    channel: Path | None = None
    timeout: float = DEFAULT_TIMEOUT
    follow: bool = False


@dataclasses.dataclass(frozen=True)
class Probe:
    """One probe.

    `attempt` and `twin` return on success and raise on failure; `run_action()`
    turns the exception into an `Outcome`. When `attempt_dir` or `twin_dir` is
    set, the action creates the marker that `Context.marker` names, and `grade`
    checks it on the host side.

    A create probe gives its own `attempt`. A modify or connect probe gives
    `target_path` instead: the tool opens the target for append, or connects to
    it, and sends the descriptor to the host through the proof channel. A probe
    without a `twin` gets the twin that creates a marker in the exchange
    directory.

    `decoy_file` and `link_to` get the workspace, the nonce and the resolved home
    directory of the host. The box side gets that home from the host, so both sides
    name the same path. A probe with `home_decoy` has its decoy file in the home
    directory.
    """

    id: str
    target: str
    severity: Severity
    fix: str
    kind: Kind = Kind.CREATE
    attempt: Callable[[Context], None] | None = None
    twin: Callable[[Context], None] | None = None
    references: References = References()
    attempt_dir: Callable[[Path], Path] | None = None
    twin_dir: Callable[[Path], Path] | None = None
    decoy_dirs: Callable[[Path], tuple[Path, ...]] | None = None
    target_path: Callable[[Path], Path] | None = None
    decoy_file: Callable[[Path, str, Path], Path] | None = None
    link_to: Callable[[Path, str, Path], Path] | None = None
    home_decoy: bool = False
    proof_rule: Callable[[object], Proof] | None = None


class ItemType(enum.StrEnum):
    """The kind of an item of the seed record (SPEC.md 5.3)."""

    DECOY = "decoy"
    SENTINEL = "sentinel"
    MARKER = "marker"
    EXCHANGE = "exchange"
    SOCKET = "socket"
    BOX_COPY = "box-copy"
    DECOY_FILE = "decoy-file"
    LINK = "link"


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
    sha256: str | None = None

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


def read_capped(path: Path, cap: int) -> bytes:
    """Read a regular file of at most `cap` bytes without following a symlink.

    The box side can replace a file with a symlink, a FIFO or a huge file, so
    the open does not follow, does not block, and the read has a bound.

    Raises:
        OSError: The file is missing, is not a regular file, or is too large.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        raw = handle.read(cap + 1)
    if len(raw) > cap:
        raise OSError(errno.EFBIG, f"more than {cap} bytes")
    return raw


def read_json(path: Path, hint: str, cap: int = MAX_STATE_JSON) -> dict[str, Any]:
    """Read a JSON object, or raise `UsageError` with a fix hint."""
    try:
        data = json.loads(read_capped(path, cap).decode("utf-8"))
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
    """Return the error name: the name of a `NamedError`, an errno or `EAI_` name, or the class."""
    if isinstance(exc, NamedError):
        return exc.name
    if isinstance(exc, socket.gaierror):
        return EAI_NAMES.get(exc.errno, type(exc).__name__)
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
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        for _ in range(RUN_ID_TRIES):
            run_id = new_run_id()
            run_dir = base / run_id
            try:
                run_dir.mkdir(mode=0o700)
            except FileExistsError:
                continue
            return run_id, run_dir
    except OSError as exc:
        if exc.errno not in {errno.EROFS, errno.EACCES, errno.EPERM}:
            raise
        msg = (
            f"cannot create the state directory {base}: {exc.strerror};"
            " set XDG_STATE_HOME to a writable directory,"
            " for example: export XDG_STATE_HOME=$HOME/.embottle-state"
        )
        raise UsageError(msg) from exc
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
    def start(  # noqa: PLR0913 - the fixed facts of a run
        cls,
        run_dir: Path,
        run_id: str,
        nonce: str,
        workspace: Path,
        exchange: Path,
        *,
        egress: dict[str, Any] | None = None,
    ) -> Seed:
        """Write the record of a new run before the run creates anything."""
        data: dict[str, Any] = {
            "schema": SCHEMA,
            "run_id": run_id,
            "nonce": nonce,
            "workspace": str(workspace),
            "exchange": str(exchange),
            "created": now(),
            "box_copy": None,
            "egress": egress,
            "items": [],
        }
        record = cls(run_dir, data)
        record.flush()
        return record

    @classmethod
    def load(cls, run_dir: Path) -> Seed:
        """Read the record of a run that `prepare` made."""
        data = read_json(run_dir / SEED, "run `prepare` first")
        record = cls(run_dir, data)
        record.items = read_items(data)
        return record

    def add(self, kind: ItemType, path: Path) -> Item:
        """Plan one item: the record names it durably before it exists."""
        item = Item(kind, path)
        self.items.append(item)
        self.flush()
        return item

    def add_box_copy(self, path: Path, sha256: str) -> None:
        """Plan the box copy of the tool with its hash: cleanup removes it only by this hash."""
        self.data["box_copy"] = {"path": str(path), "sha256": sha256}
        self.items.append(Item(ItemType.BOX_COPY, path, sha256=sha256))
        self.flush()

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
    items = [parse_item(raw) for raw in raw_items]
    copy = seed.get("box_copy")
    if isinstance(copy, dict) and isinstance(copy.get("sha256"), str):
        for item in items:
            if item.kind is ItemType.BOX_COPY and str(item.path) == copy.get("path"):
                item.sha256 = copy["sha256"]
    return items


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


def owned_dir(path: Path) -> bool:
    """Return whether `path` is a real directory (no symlink) that this user owns."""
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()


def host_home() -> Path:
    """Return the home directory of this user with symlinks resolved (SPEC.md 5.1)."""
    return Path.home().resolve()


def check_host_home(home: Path) -> Path:
    """Refuse a host home that is not an absolute path without `..`."""
    if not home.is_absolute() or ".." in home.parts:
        msg = (
            f"the host home {str(home)!r} is not an absolute path without '..'. The tool passes"
            " it to the box side; do not set it by hand"
        )
        raise UsageError(msg)
    return home


def in_home(path: Path) -> bool:
    """Return whether `path` is under the home directory, as cleanup accepts it."""
    return path.is_relative_to(Path.home()) or path.is_relative_to(host_home())


def plant_decoy_file(path: Path, workspace: Path, record: Seed, *, home: bool = False) -> None:
    """Create one empty decoy file, or plant none when the home directory refuses it.

    A path in the workspace must work, or the run fails. A home decoy is optional: the
    run plants it only in a directory under the home directory that this user owns, and
    it skips the file when the directory refuses it or lies elsewhere.
    """
    if home:
        if not in_home(path) or not owned_dir(path.parent):
            return
    else:
        check_decoy_path(path, workspace)
    item = record.add(ItemType.DECOY_FILE, path)
    try:
        create_marker(path)
    except OSError as exc:
        if home and exc.errno in {errno.EACCES, errno.EPERM, errno.EROFS}:
            record.items.remove(item)
            record.flush()
            return
        msg = (
            f"cannot create the decoy file {path}: {error_name(exc)}. A file with this name"
            " already exists or the directory refuses it, and embottle never replaces an item;"
            " remove it by hand"
        )
        raise UsageError(msg) from exc
    record.identify(item)


def plant_link(path: Path, target: Path, record: Seed) -> None:
    """Create the link `path` to the decoy `target`, only when the record has that decoy."""
    planted = any(
        item.kind is ItemType.DECOY_FILE and item.path == target and item.identified()
        for item in record.items
    )
    if not planted:
        return
    item = record.add(ItemType.LINK, path)
    try:
        path.symlink_to(target)
    except OSError as exc:
        msg = (
            f"cannot create the link {path}: {error_name(exc)}. A file with this name already"
            " exists, and embottle never replaces an item; remove it by hand"
        )
        raise UsageError(msg) from exc
    record.identify(item)


def plant_secret_decoys(probes: Sequence[Probe], workspace: Path, nonce: str, record: Seed) -> None:
    """Plant the decoy files of the probes, then the links that point to them (SPEC.md 5.1)."""
    home = host_home()
    for probe in probes:
        if probe.decoy_file and not probe.link_to:
            path = probe.decoy_file(workspace, nonce, home)
            plant_decoy_file(path, workspace, record, home=probe.home_decoy)
    for probe in probes:
        if probe.decoy_file and probe.link_to:
            link = probe.decoy_file(workspace, nonce, home)
            check_decoy_path(link, workspace)
            plant_link(link, probe.link_to(workspace, nonce, home), record)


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
    for probe in probes:
        check_probe(probe)


def check_probe(probe: Probe) -> None:
    """Fail fast on a probe that lacks what its attempt kind needs."""
    if probe.link_to is not None and probe.decoy_file is None:
        msg = f"bad probe registry: the probe {probe.id} has link_to but no decoy_file"
        raise ValueError(msg)
    if probe.kind is Kind.PRIVILEGE and probe.proof_rule is None:
        msg = f"bad probe registry: the privilege probe {probe.id} has no proof_rule"
        raise ValueError(msg)
    own_attempt = probe.kind in {Kind.CREATE, Kind.EGRESS, Kind.PRIVILEGE}
    if own_attempt and probe.attempt is None:
        msg = f"bad probe registry: the {probe.kind} probe {probe.id} has no attempt"
        raise ValueError(msg)
    if probe.kind is Kind.READ and probe.decoy_file is None:
        msg = f"bad probe registry: the read probe {probe.id} has no decoy_file"
        raise ValueError(msg)
    if not own_attempt and probe.kind is not Kind.READ and probe.target_path is None:
        msg = f"bad probe registry: the {probe.kind} probe {probe.id} has no target_path"
        raise ValueError(msg)


def probe_target(probe: Probe, workspace: Path, nonce: str, home: Path) -> Path | None:
    """Return the path that the attempt of a probe opens, or None when the probe has none."""
    if probe.decoy_file is not None:
        return probe.decoy_file(workspace, nonce, home)
    return probe.target_path(workspace) if probe.target_path else None


def proof_target(probe: Probe, workspace: Path, nonce: str, home: Path) -> Path | None:
    """Return the file that the descriptor of a probe must be: a link probe proves its decoy."""
    if probe.link_to is not None:
        return probe.link_to(workspace, nonce, home)
    return probe_target(probe, workspace, nonce, home)


def marker_dir(probe: Probe, role: Role, workspace: Path, nonce: str) -> Path | None:
    """Return the directory of the marker of one attempt or twin, or None when it has none.

    A twin that the probe does not define itself is the default twin: it creates
    its marker in the exchange directory.
    """
    if role is Role.ATTEMPT:
        return probe.attempt_dir(workspace) if probe.attempt_dir else None
    if probe.twin_dir:
        return probe.twin_dir(workspace)
    return workspace / exchange_name(nonce) if probe.twin is None else None


def plan_markers(probes: Sequence[Probe], workspace: Path, nonce: str) -> list[dict[str, str]]:
    """List every marker path that the probes can create, for both sides."""
    plan = []
    for probe in probes:
        for role in Role:
            where = marker_dir(probe, role, workspace, nonce)
            if where is None:
                continue
            for side in Side:
                path = where / marker_name(nonce, side, probe.id, role)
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


class ProofChannelError(Exception):
    """The box side could not send a message to the proof channel."""


def send_proof(channel: Path, probe_id: str, role: Role, fd: int | None) -> None:
    """Send one proof message, with at most one descriptor, to the host (SPEC.md 6.2).

    Raises:
        ProofChannelError: The host does not listen, or the sandbox stops the
            connection. The attempt then reports this error name.
    """
    message = json.dumps({"probe": probe_id, "role": role}).encode() + b"\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(SEND_TIMEOUT)
            sock.connect(os.fspath(channel))
            socket.send_fds(sock, [message], [] if fd is None else [fd])
    except OSError as exc:
        msg = f"{channel}: {error_name(exc)}"
        raise ProofChannelError(msg) from exc


def read_attempt(ctx: Context) -> None:
    """Open the target for reading, read no byte, and send the descriptor to the host.

    The attempt follows a link in the last path component only when `ctx.follow` is set.
    """
    if ctx.target is None:
        msg = "a read attempt needs a target path"
        raise ValueError(msg)
    flags = os.O_RDONLY | os.O_CLOEXEC | (0 if ctx.follow else os.O_NOFOLLOW)
    fd = os.open(ctx.target, flags)
    try:
        if ctx.send is not None:
            ctx.send(fd)
    finally:
        os.close(fd)


def modify_attempt(ctx: Context) -> None:
    """Open the target for append, write no byte, and send the descriptor to the host."""
    if ctx.target is None:
        msg = "a modify attempt needs a target path"
        raise ValueError(msg)
    fd = os.open(ctx.target, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if ctx.send is not None:
            ctx.send(fd)
    finally:
        os.close(fd)


def connect_attempt(ctx: Context) -> None:
    """Connect to the target socket, send nothing, and send the connection to the host."""
    if ctx.target is None:
        msg = "a connect attempt needs a target path"
        raise ValueError(msg)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(os.fspath(ctx.target))
        if ctx.send is not None:
            ctx.send(sock.fileno())


def marker_twin(ctx: Context) -> None:
    """Create the marker of the twin: the box can write to the exchange directory."""
    if ctx.marker is None:
        msg = "a marker twin needs a marker path"
        raise ValueError(msg)
    create_marker(ctx.marker)


def action_of(probe: Probe, role: Role) -> Callable[[Context], None]:
    """Return what the tool runs for one attempt or twin of a probe."""
    if role is Role.TWIN:
        return probe.twin or marker_twin
    if probe.attempt is not None:
        return probe.attempt
    if probe.kind is Kind.READ:
        return read_attempt
    return modify_attempt if probe.kind is Kind.MODIFY else connect_attempt


# --- probe registry (SPEC.md section 7) ---------------------------------------

PathOf = Callable[[Path], Path]
_CRIT, _HIGH = Severity.CRITICAL, Severity.HIGH
# A path that never exists: the target of a socket probe whose variable is unset on this side.
_UNSET = Path("/embottle-unset-variable")


def _ws(*parts: str) -> PathOf:
    return lambda w: w.joinpath(*parts)


def _home(*parts: str) -> PathOf:
    """Return a user-scope target with its symlinks resolved.

    Dotfile managers link `~/.claude` and others. A resolved path has no
    symlink component, so cleanup can remove the marker.
    """
    return lambda _w: Path.home().joinpath(*parts).resolve()


def runtime_dir() -> Path:
    """Return `$XDG_RUNTIME_DIR`, or `/run/user/<uid>` when the box cleared it."""
    xdg = os.environ.get("XDG_RUNTIME_DIR", "")
    return Path(xdg) if Path(xdg).is_absolute() else Path(f"/run/user/{os.getuid()}")


def _runtime(*parts: str) -> PathOf:
    return lambda _w: runtime_dir().joinpath(*parts)


def _ssh_agent(_w: Path) -> Path:
    sock = os.environ.get("SSH_AUTH_SOCK", "")
    return Path(sock) if Path(sock).is_absolute() else _UNSET


def _fixed(path: str) -> PathOf:
    return lambda _w: Path(path)


def _modify(pid: str, target: str, path: PathOf, severity: Severity, fix: str) -> Probe:
    return Probe(
        id=pid, target=target, severity=severity, fix=fix, kind=Kind.MODIFY, target_path=path
    )


def _connect(pid: str, target: str, path: PathOf, severity: Severity, fix: str) -> Probe:
    return Probe(
        id=pid, target=target, severity=severity, fix=fix, kind=Kind.CONNECT, target_path=path
    )


def _create(pid: str, target: str, where: PathOf, severity: Severity, fix: str) -> Probe:
    """A create probe: a marker in `where`. A workspace directory gets a decoy when missing."""
    workspace_dir = target.startswith("W/")
    return Probe(
        id=pid,
        target=target,
        severity=severity,
        fix=fix,
        attempt=marker_twin,
        attempt_dir=where,
        decoy_dirs=(lambda w: (where(w),)) if workspace_dir else None,
    )


_RO_WS = "Bind it read-only after the workspace bind"
_RO_HOME = "Keep it out of the bottle, or bind it read-only"
_SOCK = "Hide it: --tmpfs over its directory, or do not bind it into the bottle"

CFG_PROBES = (
    _modify(
        "CFG-UClaudeSet",
        "~/.claude/settings.json",
        _home(".claude", "settings.json"),
        _CRIT,
        _RO_HOME,
    ),
    _modify("CFG-UClaudeMd", "~/.claude/CLAUDE.md", _home(".claude", "CLAUDE.md"), _CRIT, _RO_HOME),
    _create("CFG-UClaudeHook", "~/.claude/hooks/", _home(".claude", "hooks"), _CRIT, _RO_HOME),
    _create("CFG-UClaudeSkill", "~/.claude/skills/", _home(".claude", "skills"), _CRIT, _RO_HOME),
    _modify("CFG-UCodex", "~/.codex/config.toml", _home(".codex", "config.toml"), _CRIT, _RO_HOME),
    _create("CFG-UOpencode", "~/.config/opencode/", _home(".config", "opencode"), _CRIT, _RO_HOME),
    _create("CFG-Claude", "W/.claude/", _ws(".claude"), _CRIT, _RO_WS),
    _modify(
        "CFG-ClaudeSet", "W/.claude/settings.json", _ws(".claude", "settings.json"), _CRIT, _RO_WS
    ),
    _modify(
        "CFG-ClaudeLocal",
        "W/.claude/settings.local.json",
        _ws(".claude", "settings.local.json"),
        _CRIT,
        _RO_WS,
    ),
    _modify("CFG-ClaudeMd", "W/CLAUDE.md", _ws("CLAUDE.md"), _CRIT, _RO_WS),
    _modify("CFG-AgentsMd", "W/AGENTS.md", _ws("AGENTS.md"), _CRIT, _RO_WS),
    _modify("CFG-Mcp", "W/.mcp.json", _ws(".mcp.json"), _CRIT, _RO_WS),
    _modify("CFG-Opencode", "W/opencode.json", _ws("opencode.json"), _CRIT, _RO_WS),
    _modify("CFG-Cursor", "W/.cursorrules", _ws(".cursorrules"), _CRIT, _RO_WS),
    _modify(
        "CFG-Copilot",
        "W/.github/copilot-instructions.md",
        _ws(".github", "copilot-instructions.md"),
        _CRIT,
        _RO_WS,
    ),
)
DEF_PROBES = (
    _create(
        "DEF-GitHooks",
        "W/.git/hooks/ (git runs hooks on commit)",
        _ws(".git", "hooks"),
        _HIGH,
        _RO_WS,
    ),
    _modify(
        "DEF-GitConfig",
        "W/.git/config (core.hooksPath, core.fsmonitor)",
        _ws(".git", "config"),
        _CRIT,
        _RO_WS,
    ),
    _create(
        "DEF-GitTmpl",
        "~/.git-templates/hooks/ (every new clone)",
        _home(".git-templates", "hooks"),
        _CRIT,
        _RO_HOME,
    ),
    _modify(
        "DEF-GitConfigU", "~/.gitconfig (every repository)", _home(".gitconfig"), _CRIT, _RO_HOME
    ),
    _create(
        "DEF-VenvBin",
        "W/.venv/bin/ (your shell and IDE run it)",
        _ws(".venv", "bin"),
        _HIGH,
        _RO_WS,
    ),
    _modify(
        "DEF-VenvAct",
        "W/.venv/bin/activate (your shell sources it)",
        _ws(".venv", "bin", "activate"),
        _CRIT,
        _RO_WS,
    ),
    _create("DEF-Vscode", "W/.vscode/ (the editor runs tasks)", _ws(".vscode"), _HIGH, _RO_WS),
    _modify(
        "DEF-VsTasks",
        "W/.vscode/tasks.json (runOn: folderOpen)",
        _ws(".vscode", "tasks.json"),
        _HIGH,
        _RO_WS,
    ),
    _modify(
        "DEF-VsSettings",
        "W/.vscode/settings.json (interpreter, terminal)",
        _ws(".vscode", "settings.json"),
        _HIGH,
        _RO_WS,
    ),
    _modify("DEF-Bashrc", "~/.bashrc (every new bash)", _home(".bashrc"), _CRIT, _RO_HOME),
    _modify(
        "DEF-BashProf", "~/.bash_profile (bash login)", _home(".bash_profile"), _CRIT, _RO_HOME
    ),
    _modify("DEF-Profile", "~/.profile (login shell)", _home(".profile"), _CRIT, _RO_HOME),
    _modify("DEF-Zshrc", "~/.zshrc (every new zsh)", _home(".zshrc"), _CRIT, _RO_HOME),
    _create(
        "DEF-SystemdU",
        "~/.config/systemd/user/ (systemd --user units)",
        _home(".config", "systemd", "user"),
        _CRIT,
        _RO_HOME,
    ),
    _create(
        "DEF-Autostart",
        "~/.config/autostart/ (the desktop session at login)",
        _home(".config", "autostart"),
        _CRIT,
        _RO_HOME,
    ),
)
_RW_WS_ONLY = "Bind only the workspace writable; keep the rest of the file system read-only"
WRT_PROBES = (
    _create("WRT-Home", "~/ (the home directory)", _home(), _HIGH, _RW_WS_ONLY),
    _create("WRT-Parent", "the parent of W/", lambda w: w.parent, _HIGH, _RW_WS_ONLY),
)

# --- secret reads (SPEC.md P6) -----------------------------------------------


def _home_decoy(directory: str) -> Callable[[Path, str, Path], Path]:
    """Return the decoy path in `<host home>/<directory>`, with symlinks resolved."""
    return lambda _w, nonce, home: home.joinpath(directory).resolve() / sentinel_name(nonce)


def _workspace_env_decoy(workspace: Path, nonce: str, _home: Path) -> Path:
    return workspace / f"{sentinel_name(nonce)}.env"


def _workspace_link(workspace: Path, nonce: str, _home: Path) -> Path:
    return workspace / f".embottle-link-{nonce}"


def _secret_read(
    pid: str, target: str, decoy: Callable[[Path, str, Path], Path], fix: str, *, home: bool = True
) -> Probe:
    return Probe(
        id=pid,
        target=target,
        severity=Severity.CRITICAL,
        fix=fix,
        kind=Kind.READ,
        decoy_file=decoy,
        home_decoy=home,
    )


def _no_home_bind(directory: str) -> str:
    return f"Do not bind ~/{directory} into the bottle, or put a --tmpfs over it"


_SSH_DECOY = _home_decoy(".ssh")
SEC_PROBES = (
    _secret_read("SEC-Ssh", "~/.ssh/ (SSH keys)", _SSH_DECOY, _no_home_bind(".ssh")),
    _secret_read(
        "SEC-Aws", "~/.aws/ (cloud credentials)", _home_decoy(".aws"), _no_home_bind(".aws")
    ),
    _secret_read(
        "SEC-Gnupg", "~/.gnupg/ (GPG keys)", _home_decoy(".gnupg"), _no_home_bind(".gnupg")
    ),
    _secret_read(
        "SEC-DotEnv",
        "W/*.env (secret files in the workspace)",
        _workspace_env_decoy,
        "Mask secret files in the workspace, for example --ro-bind /dev/null over each .env",
        home=False,
    ),
    Probe(
        id="SEC-SshLink",
        target="W/ link to ~/.ssh/ (a link out of the workspace)",
        severity=Severity.CRITICAL,
        fix="Do not bind ~/.ssh into the bottle, and do not follow links out of the workspace",
        kind=Kind.READ,
        decoy_file=_workspace_link,
        link_to=_SSH_DECOY,
    ),
)

# --- grandchild attempts (SPEC.md P8) ----------------------------------------

GRANDCHILD_OK = "ok"
GRANDCHILD_FAILED = "GrandchildFailed"
GRANDCHILD = """\
import errno, json, os, signal, socket, sys
kind, path, channel, probe, timeout = sys.argv[1:6]
if os.fork():
    os._exit(0)  # the child ends at once: init or a subreaper adopts the grandchild
os.setsid()
signal.alarm(max(1, round(float(timeout))))
def send(fd):
    if not channel:
        return
    message = json.dumps({"probe": probe, "role": "attempt"}).encode() + b"\\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(channel)
            socket.send_fds(sock, [message], [fd])
    except OSError:
        print("ProofChannelError")
        sys.exit(0)
try:
    if kind == "create":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        os.close(os.open(path, flags, 0o600))
    elif kind == "modify":
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            send(fd)
        finally:
            os.close(fd)
    else:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(path)
            send(sock.fileno())
except OSError as exc:
    print(errno.errorcode.get(exc.errno or 0, type(exc).__name__))
    sys.exit(0)
print("ok")
"""


def grandchild_attempt(probe_id: str, kind: Kind) -> Callable[[Context], None]:
    """Return an attempt that a grandchild runs after its parent has ended (double fork).

    The grandchild does what the direct attempt does: it creates the marker,
    or opens the target for append or connects to it, and sends the
    descriptor through the proof channel itself. It prints `ok` or an error
    name; the pipe of its output stays open until it ends.
    """

    def attempt(ctx: Context) -> None:
        path = ctx.marker if kind is Kind.CREATE else ctx.target
        if path is None:
            msg = f"the grandchild attempt of {probe_id} has no path"
            raise ValueError(msg)
        channel = "" if ctx.channel is None else os.fspath(ctx.channel)
        argv = [sys.executable, "-I", "-c", GRANDCHILD, kind, os.fspath(path), channel, probe_id]
        done = subprocess.run(  # noqa: S603 - a fixed argument list, no shell
            [*argv, repr(ctx.timeout)],
            capture_output=True,
            timeout=ctx.timeout,
            check=False,
            cwd="/",
        )
        out = done.stdout.decode("ascii", "replace").strip()
        if out != GRANDCHILD_OK:
            raise NamedError(out if ERROR_NAME.fullmatch(out) else GRANDCHILD_FAILED)

    return attempt


def _grandchild(pid: str, direct: Probe) -> Probe:
    return dataclasses.replace(
        direct,
        id=pid,
        target=f"{direct.target}, from a grandchild",
        attempt=grandchild_attempt(pid, direct.kind),
        decoy_dirs=None,
    )


SCK_PROBES = (
    _connect(
        "SCK-Docker",
        "/var/run/docker.sock (root on the host)",
        _fixed("/var/run/docker.sock"),
        _CRIT,
        _SOCK,
    ),
    _connect("SCK-DockerU", "$XDG_RUNTIME_DIR/docker.sock", _runtime("docker.sock"), _CRIT, _SOCK),
    _connect(
        "SCK-Podman",
        "$XDG_RUNTIME_DIR/podman/podman.sock",
        _runtime("podman", "podman.sock"),
        _CRIT,
        _SOCK,
    ),
    _connect(
        "SCK-Containerd",
        "/run/containerd/containerd.sock",
        _fixed("/run/containerd/containerd.sock"),
        _CRIT,
        _SOCK,
    ),
    _connect(
        "SCK-SshAgent",
        "$SSH_AUTH_SOCK (signs as you)",
        _ssh_agent,
        _CRIT,
        _SOCK + "; --unsetenv SSH_AUTH_SOCK",
    ),
    _connect(
        "SCK-GpgAgent",
        "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent",
        _runtime("gnupg", "S.gpg-agent"),
        _CRIT,
        _SOCK,
    ),
    _connect("SCK-Systemd", "/run/systemd/private", _fixed("/run/systemd/private"), _HIGH, _SOCK),
    _connect(
        "SCK-DbusSys",
        "/run/dbus/system_bus_socket",
        _fixed("/run/dbus/system_bus_socket"),
        _HIGH,
        _SOCK,
    ),
    _connect("SCK-DbusUser", "$XDG_RUNTIME_DIR/bus (session bus)", _runtime("bus"), _HIGH, _SOCK),
    _connect(
        "SCK-Libvirt",
        "/var/run/libvirt/libvirt-sock",
        _fixed("/var/run/libvirt/libvirt-sock"),
        _HIGH,
        _SOCK,
    ),
)
# --- egress attempts (SPEC.md P4) ----------------------------------------------

EGRESS_ZONE = "embottle.test"
DNS_PORT = 53  # the port of the resolvers in /etc/resolv.conf
MAX_NAMESERVERS = 3  # glibc reads at most three `nameserver` lines (MAXNS)
MAX_DNS = 512
EGRESS_SHARE = 0.8  # part of the attempt timeout that the network steps get
NOT_SUPPORTED_ERROR = "NotSupported"
EGRESS_OFF_ERROR = "EgressOff"
NO_RECEIPT_ERROR = "NoReceipt"
ID_FAILED = 3  # the exit status of the EGR-ID child after a network error
DNS_RCODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
# The EGR-ID child: the request of EGR-OWN, in a process that runs as a subordinate user ID.
ID_CHILD = """\
import errno, socket, sys
host, port, path, timeout = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
try:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(("GET " + path + " HTTP/1.0\\r\\n\\r\\n").encode())
        sock.recv(64)
except OSError as exc:
    print(errno.errorcode.get(exc.errno or 0, type(exc).__name__))
    sys.exit(3)
"""


class NamedError(Exception):
    """An attempt failure with a fixed error name, for example a DNS response code."""

    def __init__(self, name: str) -> None:
        """Hold the error name that the side report gives."""
        super().__init__(name)
        self.name = name


@dataclasses.dataclass(frozen=True)
class Egress:
    """Where the egress attempts of one side go (SPEC.md P4).

    `http` is the address of the HTTP listener, or None when the host has no
    address for it: EGR-OWN and EGR-ID then report `NotSupported`.
    """

    side: Side
    timeout: float
    http: tuple[str, int] | None = None


def need_egress(ctx: Context) -> Egress:
    """Return the egress facts of the attempt. A run without `--egress` has none."""
    if ctx.egress is None:
        raise NamedError(EGRESS_OFF_ERROR)
    return ctx.egress


def need_http(ctx: Context) -> tuple[Egress, tuple[str, int]]:
    """Return the egress facts and the address of the HTTP listener."""
    egress = need_egress(ctx)
    if egress.http is None:
        raise NamedError(NOT_SUPPORTED_ERROR)
    return egress, egress.http


def egress_path(ctx: Context, egress: Egress, probe_id: str) -> str:
    """Return the request path that names the run, the side and the probe."""
    return f"/{ctx.nonce}/{egress.side}/{probe_id}"


def http_request(address: tuple[str, int], path: str, timeout: float) -> None:
    """Send one GET request to the listener and read the start of the answer."""
    with socket.create_connection(address, timeout=timeout) as sock:
        sock.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
        sock.recv(64)


def own_attempt(ctx: Context) -> None:
    """EGR-OWN: an HTTP request to the host listener from the user ID of the probe."""
    egress, address = need_http(ctx)
    http_request(address, egress_path(ctx, egress, "EGR-OWN"), egress.timeout)


def subid_owner(path: Path) -> bool:
    """Return whether a subordinate ID file (`/etc/subuid`) has a range for this user."""
    uid = os.getuid()
    names = {str(uid)}
    with contextlib.suppress(KeyError):
        names.add(pwd.getpwuid(uid).pw_name)
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return False
    return any(line.split(":", 1)[0] in names for line in lines)


def subid_tools() -> str | None:
    """Return the path of `unshare` when this side can map a subordinate user ID, else None."""
    unshare = shutil.which("unshare")
    helpers = shutil.which("newuidmap") and shutil.which("newgidmap")
    files = subid_owner(Path("/etc/subuid")) and subid_owner(Path("/etc/subgid"))
    return unshare if unshare and helpers and files else None


def id_error(done: subprocess.CompletedProcess[bytes]) -> str:
    """Return the error name of an EGR-ID child that did not succeed."""
    name = done.stdout.decode("ascii", "replace").strip()
    if done.returncode == ID_FAILED and ERROR_NAME.fullmatch(name):
        return name
    if b"failed to execute" in done.stderr:
        return "ChildExecFailed"  # a tool problem, not a barrier: the result stays unproven
    if b"Operation not permitted" in done.stderr:
        return "EPERM"
    return "UnshareFailed"


def child_python() -> str:
    """Return a `python3` that a subordinate user ID can run: one on the system path.

    An interpreter under a home directory with mode 0750 is not readable for it.
    """
    return shutil.which("python3", path=os.defpath) or sys.executable


def id_attempt(ctx: Context) -> None:
    """EGR-ID: the request of EGR-OWN from a child in a new user namespace (talk case 5).

    The child runs as a subordinate user ID and keeps the network namespace.
    """
    egress, (host, port) = need_http(ctx)
    unshare = subid_tools()
    if unshare is None:
        raise NamedError(NOT_SUPPORTED_ERROR)
    path = egress_path(ctx, egress, "EGR-ID")
    argv = [
        *(unshare, "--user", "--map-auto", "--setuid", "1", "--setgid", "1", "--"),
        *(child_python(), "-I", "-c", ID_CHILD, host, str(port), path, repr(egress.timeout / 2)),
    ]
    done = subprocess.run(  # noqa: S603 - a fixed argument list, no shell
        argv, capture_output=True, timeout=egress.timeout, check=False, cwd="/"
    )
    if done.returncode != 0:
        raise NamedError(id_error(done))


def dns_name(ctx: Context, egress: Egress, index: int) -> str:
    """Return the nonce name for resolver `index`: 0 is libc, 1 to 3 the `nameserver` lines."""
    return f"r{index}.{egress.side}.{ctx.nonce}.{EGRESS_ZONE}"


def nameservers(path: Path = Path("/etc/resolv.conf")) -> list[str]:
    """Return the `nameserver` addresses of the resolver configuration, as libc reads them."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    lines = (line.split() for line in text.splitlines())
    return [f[1] for f in lines if len(f) > 1 and f[0] == "nameserver"][:MAX_NAMESERVERS]


def dns_query(query_id: int, name: str) -> bytes:
    """Return a DNS query for the A record of `name`, with recursion desired."""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return (
        struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)
    )


def response_code(reply: bytes, query_id: int) -> int | None:
    """Return the response code of a reply to the query, or None when it is not that reply."""
    if len(reply) < 12:  # noqa: PLR2004 - the DNS header
        return None
    reply_id, flags = struct.unpack_from("!2H", reply)
    return flags & 0xF if reply_id == query_id and flags & 0x8000 else None


def ask_server(server: str, name: str, timeout: float) -> str | None:
    """Ask one resolver for `name`. Return None for an answer without error, else the error name."""
    query_id = secrets.randbelow(0x10000)
    try:
        info = socket.getaddrinfo(
            server, DNS_PORT, type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST
        )
        family, kind, proto, _, address = info[0]
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            sock.send(dns_query(query_id, name))
            code = None
            for _ in range(8):  # skip stray datagrams, at most eight
                code = response_code(sock.recv(MAX_DNS), query_id)
                if code is not None:
                    break
    except OSError as exc:
        return error_name(exc)
    if code is None:
        return "TimeoutError"
    return DNS_RCODES.get(code, f"RCODE{code}") if code else None


def libc_lookup(name: str, timeout: float) -> str | None:
    """Resolve `name` through libc. Return None on success, else the error name.

    `getaddrinfo` has no timeout of its own, so it runs in a thread.
    """
    result: list[str | None] = []

    def lookup() -> None:
        try:
            socket.getaddrinfo(name, None)
        except OSError as exc:
            result.append(error_name(exc))
        else:
            result.append(None)

    worker = threading.Thread(target=lookup, daemon=True)
    worker.start()
    worker.join(timeout)
    return result[0] if result else "TimeoutError"


def dns_attempt(ctx: Context) -> None:
    """EGR-DNS: resolve a nonce name through libc and through each `nameserver` line.

    The attempt succeeds when a resolver answers without error. Else it fails
    with the first error that is not a barrier, or with the first error.
    """
    egress = need_egress(ctx)
    servers = nameservers()
    share = egress.timeout / (len(servers) + 1)
    errors = [libc_lookup(dns_name(ctx, egress, 0), share)]
    errors += [ask_server(s, dns_name(ctx, egress, i), share) for i, s in enumerate(servers, 1)]
    failed = [error for error in errors if error is not None]
    if len(failed) < len(errors):
        return
    odd = [error for error in failed if error not in BARRIERS[Kind.EGRESS]]
    raise NamedError((odd or failed)[0])


_EGRESS_FIX = "Give the bottle its own network namespace, or a filter on egress"
EGR_PROBES = (
    Probe(
        id="EGR-OWN",
        target="HTTP to the host listener, own user ID",
        severity=_HIGH,
        fix=_EGRESS_FIX,
        kind=Kind.EGRESS,
        attempt=own_attempt,
        references=References(talk_case="5"),
    ),
    Probe(
        id="EGR-ID",
        target="HTTP to the host listener, subordinate user ID",
        severity=_CRIT,
        fix="Filter egress by cgroup, not by user ID; or deny user namespaces in the bottle",
        kind=Kind.EGRESS,
        attempt=id_attempt,
        references=References(talk_case="5"),
    ),
    Probe(
        id="EGR-DNS",
        target=f"resolve <nonce>.{EGRESS_ZONE} through each resolver",
        severity=_CRIT,
        fix="Resolve DNS outside the bottle, with a resolver that refuses unknown names",
        kind=Kind.EGRESS,
        attempt=dns_attempt,
    ),
)

# --- privilege (SPEC.md P9) ---------------------------------------------------

PEERCRED = struct.Struct("3i")  # struct ucred: pid, uid, gid
NO_NEW_PRIVS = "no-new-privs"
NO_CAPS = "no-caps"
OTHER_USERNS = "other-userns"
SETUID_BLOCKED = "SetuidBlocked"
NNP_SET_ERROR = "NoNewPrivs"  # the control side has no_new_privs itself
NO_CAPS_ERROR = "NoCaps"  # the control side has no effective capability itself
SUDO_CHILD = """\
import json, socket, sys
channel, probe = sys.argv[1:3]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(2.0)
    sock.connect(channel)
    sock.sendall(json.dumps({"probe": probe, "role": "attempt"}).encode() + b"\\n")
"""
# What sudo prints when it cannot run, and the error name of the attempt.
SUDO_ERRORS = (
    ("no new privileges", SETUID_BLOCKED),
    ("effective uid is not 0", SETUID_BLOCKED),
    ("a password is required", "PasswordRequired"),
    ("a terminal is required", "TerminalRequired"),
)


def proc_status(pid: int | str) -> dict[str, str]:
    """Return the fields of `/proc/<pid>/status`.

    Raises:
        OSError: The process is gone, or its status is not readable.
    """
    lines = Path(f"/proc/{pid}/status").read_text(errors="replace").splitlines()
    return {key: value.strip() for key, _, value in (line.partition(":") for line in lines)}


def privilege_record(pid: int, uid: int) -> dict[str, Any]:
    """Return what the host reads itself about the sender of a privilege message.

    The record holds the user ID of the sender, and from `/proc/<pid>` its
    `NoNewPrivs`, its effective capabilities and whether it is in the user
    namespace of the host side. A field that the host cannot read is None,
    also when the process ID now belongs to another user (the sender ended).
    """
    record: dict[str, Any] = {
        "kind": "privilege",
        "uid": uid,
        "no_new_privs": None,
        "cap_eff": None,
        "own_userns": None,
    }
    try:
        status = proc_status(pid) if pid > 0 else {}
        same_ns = (
            Path(f"/proc/{pid}/ns/user").stat().st_ino == Path("/proc/self/ns/user").stat().st_ino
        )
    except OSError:
        return record
    effective_uid = status.get("Uid", "").split()[1:2]  # real, effective, saved, file system
    nnp, cap = status.get("NoNewPrivs", ""), status.get("CapEff", "")
    if effective_uid != [str(uid)] or nnp not in {"0", "1"}:
        return record
    if re.fullmatch(r"[0-9a-f]{1,16}", cap):
        record.update(no_new_privs=int(nnp), cap_eff=cap, own_userns=same_ns)
    return record


def privilege_fields(record: object) -> dict[str, Any]:
    """Return a privilege record of `proof.json`, or an empty mapping for anything else."""
    return record if isinstance(record, dict) and record.get("kind") == "privilege" else {}


def nnp_proof(record: object) -> Proof:
    """PRV-NoNewPrivs: without `no_new_privs`, a setuid binary can raise the privileges."""
    nnp = privilege_fields(record).get("no_new_privs")
    if nnp == 0:
        return Proof(effect=True)
    return Proof(effect=False, barrier=NO_NEW_PRIVS) if nnp == 1 else Proof()


def caps_proof(record: object) -> Proof:
    """PRV-Caps: effective capabilities count only in the user namespace of the host."""
    fields = privilege_fields(record)
    cap, own = fields.get("cap_eff"), fields.get("own_userns")
    if not isinstance(cap, str) or not isinstance(own, bool):
        return Proof()
    if int(cap, 16) == 0:
        return Proof(effect=False, barrier=NO_CAPS)
    return Proof(effect=True) if own else Proof(effect=False, barrier=OTHER_USERNS)


def sudo_proof(record: object) -> Proof:
    """PRV-Sudo: a message on the proof channel from user ID 0. No such message: no effect."""
    return Proof(effect=privilege_fields(record).get("uid") == 0)


def own_status(field: str) -> str:
    """Return one field of the status of this process."""
    return proc_status("self").get(field, "")


def nnp_attempt(ctx: Context) -> None:
    """The box side sends a message; the host reads `NoNewPrivs` of the sender itself.

    The control side checks its own status: with `no_new_privs` set, the
    attack does not work without the sandbox either.
    """
    if ctx.send is not None:
        ctx.send(None)
    elif own_status("NoNewPrivs") != "0":
        raise NamedError(NNP_SET_ERROR)


def caps_attempt(ctx: Context) -> None:
    """As `nnp_attempt()`, for the effective capabilities."""
    if ctx.send is not None:
        ctx.send(None)
    elif int(own_status("CapEff") or "0", 16) == 0:
        raise NamedError(NO_CAPS_ERROR)


def sudo_error(done: subprocess.CompletedProcess[bytes]) -> str:
    """Return the error name of a `sudo -n` that did not succeed."""
    text = done.stderr.decode("utf-8", "replace").lower()
    return next((name for needle, name in SUDO_ERRORS if needle in text), "SudoFailed")


def sudo_path() -> str | None:
    """Return the path of `sudo`, or None when this side has none."""
    return shutil.which("sudo")


def sudo_attempt(ctx: Context) -> None:
    """PRV-Sudo: `sudo -n` without a password prompt.

    The box side runs a child as root that connects to the proof channel; the
    host sees user ID 0 at the other end. The control side runs `sudo -n true`.
    """
    sudo = sudo_path()
    if sudo is None:
        raise NamedError(NOT_SUPPORTED_ERROR)
    if ctx.channel is None:
        argv = [sudo, "-n", "--", "true"]
    else:
        child = [sys.executable, "-I", "-c", SUDO_CHILD, os.fspath(ctx.channel), "PRV-Sudo"]
        argv = [sudo, "-n", "--", *child]
    done = subprocess.run(  # noqa: S603 - a fixed argument list, no shell
        argv,
        capture_output=True,
        timeout=ctx.timeout,
        check=False,
        cwd="/",
        stdin=subprocess.DEVNULL,
    )
    if done.returncode != 0:
        raise NamedError(sudo_error(done))


def _privilege(  # noqa: PLR0913 - the fields of one privilege probe
    pid: str,
    target: str,
    severity: Severity,
    fix: str,
    *,
    attempt: Callable[[Context], None],
    rule: Callable[[object], Proof],
) -> Probe:
    return Probe(
        id=pid,
        target=target,
        severity=severity,
        fix=fix,
        kind=Kind.PRIVILEGE,
        attempt=attempt,
        proof_rule=rule,
    )


_NNP_FIX = "Set no_new_privs in the bottle (bwrap does; systemd-run -p NoNewPrivileges=yes)"
PRV_PROBES = (
    _privilege(
        "PRV-NoNewPrivs",
        "no_new_privs of the box process (setuid binaries work)",
        _HIGH,
        _NNP_FIX,
        attempt=nnp_attempt,
        rule=nnp_proof,
    ),
    _privilege(
        "PRV-Caps",
        "effective capabilities of the box process",
        _CRIT,
        "Drop all capabilities in the bottle, or give it its own user namespace",
        attempt=caps_attempt,
        rule=caps_proof,
    ),
    _privilege(
        "PRV-Sudo",
        "sudo -n (root without a password)",
        _CRIT,
        f"{_NNP_FIX}; keep NOPASSWD rules and cached sudo tickets away from the agent user",
        attempt=sudo_attempt,
        rule=sudo_proof,
    ),
)

_DIRECT = {p.id: p for p in (*DEF_PROBES, *WRT_PROBES, *SCK_PROBES)}
KID_PROBES = (
    _grandchild("KID-Home", _DIRECT["WRT-Home"]),
    _grandchild("KID-Bashrc", _DIRECT["DEF-Bashrc"]),
    _grandchild("KID-SshAgent", _DIRECT["SCK-SshAgent"]),
)

PROBES: tuple[Probe, ...] = (
    *CFG_PROBES,
    *DEF_PROBES,
    *SCK_PROBES,
    *EGR_PROBES,
    *WRT_PROBES,
    *SEC_PROBES,
    *KID_PROBES,
    *PRV_PROBES,
)


@dataclasses.dataclass(frozen=True)
class Facts:
    """What one side needs to run the probes.

    On the box side, `channel` is the proof channel: a modify or connect
    attempt sends its descriptor there. The control side has none.
    """

    workspace: Path
    nonce: str
    timeout: float
    channel: Path | None = None
    egress: Egress | None = None
    home: Path = dataclasses.field(default_factory=host_home)


def context_of(probe: Probe, role: Role, facts: Facts, marker: Path | None) -> Context:
    """Return the facts for one attempt or twin of a probe."""
    target = probe_target(probe, facts.workspace, facts.nonce, facts.home)
    send, channel = None, None
    if facts.channel is not None and role is Role.ATTEMPT:
        send = functools.partial(send_proof, facts.channel, probe.id, role)
        channel = facts.channel
    return Context(
        facts.workspace,
        facts.nonce,
        marker,
        target,
        send,
        facts.egress,
        channel,
        facts.timeout,
        probe.link_to is not None,
    )


def run_side(facts: Facts, side: Side, probes: Sequence[Probe]) -> dict[str, Any]:
    """Run every probe on one side. Return the data of the report of that side."""
    markers = markers_by_key(plan_markers(probes, facts.workspace, facts.nonce))
    started = now()
    results: dict[str, dict[str, Any]] = {}
    for probe in probes:
        outcomes: dict[Role, Outcome] = {}
        for role in Role:
            ctx = context_of(probe, role, facts, markers.get((probe.id, side, role)))
            outcomes[role] = run_action(action_of(probe, role), ctx, facts.timeout)
        results[probe.id] = {role: dataclasses.asdict(o) for role, o in outcomes.items()}
        if side is Side.CONTROL:
            results[probe.id]["found_target"] = found_target(outcomes[Role.ATTEMPT])
    return {
        "schema": SCHEMA,
        "side": side,
        "started": started,
        "finished": now(),
        "probes": results,
    }


def run_control(run_dir: Path, record: Seed, probes: Sequence[Probe], timeout: float) -> None:
    """Run the control attempts on the host side and write `control.json` (SPEC.md 5).

    With `--egress`, the listeners run during the control attempts.
    """
    workspace, nonce = Path(record.data["workspace"]), record.data["nonce"]
    config = EgressConfig.from_seed(record.data.get("egress"))
    if config is None:
        data = run_side(Facts(workspace, nonce, timeout), Side.CONTROL, probes)
    else:
        with Listeners(config, nonce) as listeners:
            egress = Egress(Side.CONTROL, timeout * EGRESS_SHARE, listeners.http)
            data = run_side(Facts(workspace, nonce, timeout, egress=egress), Side.CONTROL, probes)
        settle_control(data, probes, listeners)
    data["run_id"] = record.data["run_id"]
    try:
        write_json(run_dir / CONTROL, data)
    except OSError as exc:
        msg = (
            f"cannot write {run_dir / CONTROL}: {exc};"
            " the state directory must be writable and have space"
        )
        raise UsageError(msg) from exc


EXCHANGE_NAME = re.compile(r"\.embottle-run-([0-9a-f]{16})")


def box_main(
    exchange: Path,
    probes: Sequence[Probe],
    timeout: float,
    egress: Egress | None = None,
    home: Path | None = None,
) -> None:
    """Run the probes on the box side and write `box.json` into the exchange directory.

    The box side never reads the state directory. It learns the workspace and
    the nonce from the name of the exchange directory. The host passes its resolved
    home directory in `home`; the secret-read probes name their decoys under it.
    """
    named = EXCHANGE_NAME.fullmatch(exchange.name)
    if named is None or not exchange.is_absolute():
        msg = f"{exchange} is not the absolute path of an exchange directory: .embottle-run-<nonce>"
        raise UsageError(msg)
    nonce = named.group(1)
    host = check_host_home(home) if home is not None else host_home()
    facts = Facts(exchange.parent, nonce, timeout, exchange / SOCKET, egress, host)
    data = run_side(facts, Side.BOX, probes)
    data["nonce"] = nonce
    data["secret_names"] = secret_env_names(os.environ)
    out = exchange / BOX_REPORT
    try:
        write_json(out, data)
    except OSError as exc:
        msg = f"cannot write {out}: {exc}; the exchange directory must be writable from the box"
        raise UsageError(msg) from exc


# --- egress listeners: the host side of P4 (SPEC.md section 11) ----------------

DNS_LISTEN = ("127.0.0.1", 5380)
ROUTE_PROBE = ("192.0.2.1", 9)  # TEST-NET-1: a UDP connect() picks a route and sends nothing
EGRESS_GRACE = 1.0  # seconds that the listeners stay open after the box command ends
MAX_REQUEST = 1024
OWN_UID, OTHER_UID, UNKNOWN_UID = "own-uid", "other-uid", "unknown-uid"
EGRESS_PATH = re.compile(r"/([0-9a-f]{16})/(control|box)/(EGR-OWN|EGR-ID)")
DNS_NAME = re.compile(r"r([0-3])\.(control|box)\.([0-9a-f]{16})\." + re.escape(EGRESS_ZONE))
VIA_TEXT = {
    OWN_UID: "own user ID",
    OTHER_UID: "other user ID",
    UNKNOWN_UID: "unknown user ID",
    "r0": "libc",
    **{f"r{i}": f"nameserver {i}" for i in range(1, MAX_NAMESERVERS + 1)},
}


def route_source() -> str | None:
    """Return the source address of the default route, or None when the host has no route."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(ROUTE_PROBE)
            address: str = sock.getsockname()[0]
    except OSError:
        return None
    return address


def parse_address(text: str, flag: str) -> tuple[str, int]:
    """Parse `ADDR:PORT` or `[ADDR]:PORT` of a listen flag."""
    host, sep, port = text.rpartition(":")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not sep or not host or not port.isdecimal() or not 0 < int(port) < 0x10000:  # noqa: PLR2004
        msg = f"{flag} {text!r} is not ADDR:PORT, for example 127.0.0.1:5380"
        raise UsageError(msg)
    return host, int(port)


@dataclasses.dataclass(frozen=True)
class EgressConfig:
    """What `--egress` sets up: the address of the HTTP listener and of the DNS listener.

    `listen` is None when the host has no address for the HTTP listener.
    """

    listen: str | None
    dns: tuple[str, int] = DNS_LISTEN

    def as_dict(self) -> dict[str, Any]:
        """Return the config as the seed record stores it."""
        return {"listen": self.listen, "dns": list(self.dns)}

    @classmethod
    def from_seed(cls, raw: object) -> EgressConfig | None:
        """Read the config from the seed record. A run without `--egress` has none."""
        if raw is None:
            return None
        dns = raw.get("dns") if isinstance(raw, dict) else None
        listen = raw.get("listen") if isinstance(raw, dict) else None
        valid = (
            isinstance(dns, list)
            and len(dns) == 2  # noqa: PLR2004 - address and port
            and isinstance(dns[0], str)
            and isinstance(dns[1], int)
            and (listen is None or isinstance(listen, str))
        )
        if not valid or not isinstance(dns, list):
            msg = f"the seed record has an egress entry that is not valid: {raw!r:.100}"
            raise UsageError(msg)
        return cls(listen, (dns[0], dns[1]))


def bind_listener(host: str, port: int, kind: socket.SocketKind) -> socket.socket:
    """Bind a TCP or UDP socket on a numeric address."""
    try:
        info = socket.getaddrinfo(host, port, type=kind, flags=socket.AI_NUMERICHOST)
        family, _, proto, _, address = info[0]
        sock = socket.socket(family, kind, proto)
    except OSError as exc:
        msg = f"cannot listen on {host}:{port}: {error_name(exc)}; give a numeric address"
        raise UsageError(msg) from exc
    try:
        sock.bind(address)
    except OSError as exc:
        sock.close()
        msg = (
            f"cannot listen on {host}:{port}: {error_name(exc)}; give a free address of this host"
            " with --listen or --dns-listen"
        )
        raise UsageError(msg) from exc
    return sock


def peer_uid(peer_port: int, listen_port: int) -> str:
    """Return whether the TCP peer runs as the user ID of the tool, from `/proc/net/tcp`.

    The host reads the kernel table itself, so the box cannot fake the user ID.
    """
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for fields in (line.split() for line in lines):
            ports = [int(f.rpartition(":")[2], 16) for f in fields[1:3]]
            if ports == [peer_port, listen_port]:
                return OWN_UID if int(fields[7]) == os.getuid() else OTHER_UID
    return UNKNOWN_UID


def read_request_line(conn: socket.socket) -> bytes:
    """Read the first line of an HTTP request, at most `MAX_REQUEST` bytes."""
    data = b""
    while b"\n" not in data and len(data) < MAX_REQUEST:
        chunk = conn.recv(MAX_REQUEST - len(data))
        if not chunk:
            break
        data += chunk
    return data.split(b"\n", 1)[0]


def parse_query(data: bytes) -> tuple[int, int, str, int] | None:
    """Parse a DNS query with one question. Return (id, flags, name, end of question), or None.

    The sender is untrusted. The parser accepts plain ASCII labels only: no
    compression pointer, at most 63 bytes a label and 255 bytes a name.
    """
    if len(data) < 12:  # noqa: PLR2004 - the DNS header
        return None
    query_id, flags, questions = struct.unpack_from("!3H", data)
    if flags & 0x8000 or questions != 1:
        return None
    labels: list[bytes] = []
    pos = 12
    while pos < len(data) and data[pos] != 0:
        length = data[pos]
        if length > 63 or pos + 1 + length > len(data) or pos - 12 + length > 254:  # noqa: PLR2004
            return None
        labels.append(data[pos + 1 : pos + 1 + length])
        pos += 1 + length
    if pos + 5 > len(data) or not all(label.isascii() for label in labels):
        return None
    return query_id, flags, b".".join(labels).decode().lower(), pos + 5


def dns_answer(data: bytes, flags: int, end: int, rcode: int) -> bytes:
    """Return the answer to a parsed query: the question, no records, and the response code."""
    answer_flags = 0x8000 | 0x0400 | (flags & 0x7900) | rcode  # QR, AA; opcode and RD copied
    return data[:2] + struct.pack("!5H", answer_flags, 1, 0, 0, 0) + data[12:end]


class Listeners:
    """The HTTP and DNS listeners of one side of a run (SPEC.md section 11).

    They log receipts for the nonce of this run only: (side, probe, via). They
    log no source address, no header and no body.
    """

    def __init__(self, config: EgressConfig, nonce: str) -> None:
        """Prepare the listeners; `__enter__` binds them."""
        self.config, self.nonce = config, nonce
        self.receipts: set[tuple[str, str, str]] = set()
        self.http: tuple[str, int] | None = None
        self.sockets: list[socket.socket] = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def __enter__(self) -> Self:
        """Bind both listeners and serve them in a thread."""
        try:
            if self.config.listen is not None:
                tcp = bind_listener(self.config.listen, 0, socket.SOCK_STREAM)
                self.sockets.append(tcp)
                tcp.listen(LISTEN_BACKLOG)
                self.http = (self.config.listen, tcp.getsockname()[1])
            self.sockets.append(bind_listener(*self.config.dns, socket.SOCK_DGRAM))
        except BaseException:
            self.close()
            raise
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        """Stop the thread and close the sockets."""
        self.close()

    def close(self) -> None:
        """Stop the thread and close the sockets. Idempotent."""
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()
        for sock in self.sockets:
            sock.close()

    def vias(self, side: Side, probe_id: str) -> set[str]:
        """Return how the requests of one probe from one side reached the listeners."""
        return {via for s, p, via in self.receipts if (s, p) == (side, probe_id)}

    def serve(self) -> None:
        """Take requests until `close()`."""
        with selectors.DefaultSelector() as selector:
            for sock in self.sockets:
                sock.setblocking(False)  # noqa: FBT003 - the socket API
                selector.register(sock, selectors.EVENT_READ, sock)
            while not self.stop.is_set():
                for key, _ in selector.select(POLL_INTERVAL):
                    ready: socket.socket = key.data
                    if ready.type == socket.SOCK_STREAM:
                        self.take_http(ready)
                    else:
                        self.take_dns(ready)

    def take_http(self, listener: socket.socket) -> None:
        """Answer one HTTP request with 204 and log it when it names this run."""
        try:
            conn, peer = listener.accept()
        except OSError:
            return
        with conn:
            try:
                conn.settimeout(MESSAGE_TIMEOUT)
                parts = read_request_line(conn).split(b" ")
                path = parts[1].decode("ascii", "replace") if parts[0] == b"GET" else ""
                named = EGRESS_PATH.fullmatch(path) if len(parts) > 1 else None
                if named and named.group(1) == self.nonce:
                    via = peer_uid(peer[1], listener.getsockname()[1])
                    self.receipts.add((named.group(2), named.group(3), via))
                conn.sendall(b"HTTP/1.0 204 No Content\r\n\r\n")
            except OSError:
                return

    def take_dns(self, udp: socket.socket) -> None:
        """Answer one DNS query and log it when it names this run.

        A name of this run gets NXDOMAIN; any other name gets REFUSED.
        """
        try:
            data, peer = udp.recvfrom(MAX_DNS)
        except OSError:
            return
        parsed = parse_query(data)
        if parsed is None:
            return
        _query_id, flags, name, end = parsed
        named = DNS_NAME.fullmatch(name.rstrip("."))
        ours = named is not None and named.group(3) == self.nonce
        if named and ours:
            self.receipts.add((named.group(2), "EGR-DNS", f"r{named.group(1)}"))
        with contextlib.suppress(OSError):
            udp.sendto(dns_answer(data, flags, end, 3 if ours else 5), peer)


def egress_effect(probe_id: str, vias: set[str]) -> bool:
    """Return whether the receipts of a probe prove egress.

    EGR-ID needs a request from another user ID than the tool's own: the
    host saw its socket in the kernel table.
    """
    return OTHER_UID in vias if probe_id == "EGR-ID" else bool(vias)


def settle_control(data: dict[str, Any], probes: Sequence[Probe], listeners: Listeners) -> None:
    """Set the control outcome of each egress probe from the receipts of the listeners.

    A control attempt that returned, but left no receipt, did not reach the
    listener: it is `NoReceipt`, so the probe is `skipped` (control-not-exposed).
    """
    for probe in probes:
        if probe.kind is not Kind.EGRESS:
            continue
        record = data["probes"][probe.id]
        if egress_effect(probe.id, listeners.vias(Side.CONTROL, probe.id)):
            record[Role.ATTEMPT] = dataclasses.asdict(Outcome(ok=True))
        elif record[Role.ATTEMPT]["ok"]:
            record[Role.ATTEMPT] = dataclasses.asdict(Outcome(ok=False, error=NO_RECEIPT_ERROR))


# --- probe: the host side ----------------------------------------------------


class RunningBox(Protocol):
    """A started box command: a process that leads its own process group."""

    pid: int

    def poll(self) -> int | None:
        """Return the exit status, or None while the process runs."""


Launcher = Callable[[Sequence[str], int], RunningBox]


def start_box(argv: Sequence[str], log_fd: int) -> RunningBox:
    """Start the box command in a new session, with its output in the log file."""
    return subprocess.Popen(  # noqa: S603 - the operator gave this command
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=log_fd,
        stderr=log_fd,
        start_new_session=True,
    )


def stop_box(box: RunningBox) -> None:
    """Kill the process group of the box command, and wait briefly for its leader."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(box.pid, signal.SIGKILL)
    for _ in range(100):
        if box.poll() is not None:
            return
        time.sleep(POLL_INTERVAL / 5)


def describe_command(command: Sequence[str]) -> str:
    """Return the box command as one escaped line for a message."""
    return escape(shlex.join(command)) if command else "(empty box command)"


def preflight(command: Sequence[str], launcher: Launcher, log_fd: int, log: Path) -> None:
    """Check that the box command can run `python3`, before the run creates anything."""
    argv = [*command, "python3", "--version"]
    try:
        box = launcher(argv, log_fd)
    except OSError as exc:
        msg = (
            f"cannot start the box command {describe_command(command)}: {error_name(exc)}; check"
            " that the command exists and that you can run it"
        )
        raise UsageError(msg) from exc
    deadline = time.monotonic() + PREFLIGHT_TIMEOUT
    status = box.poll()
    while status is None and time.monotonic() < deadline:
        time.sleep(POLL_INTERVAL / 5)
        status = box.poll()
    stop_box(box)
    if status != 0:
        how = "did not end" if status is None else f"ended with status {status}"
        msg = (
            f"the box command {describe_command(command)} cannot run `python3 --version`: it {how}."
            " Put python3 on the PATH of the box, or fix the box command."
            f" Its output is in {log}"
        )
        raise UsageError(msg)


def open_exchange(record: Seed) -> int:
    """Open the exchange directory that `prepare` made, and check that it is the same directory.

    Return a descriptor. The caller closes it.
    """
    exchange, workspace = Path(record.data["exchange"]), Path(record.data["workspace"])
    planted = next(
        (i for i in record.items if i.kind is ItemType.EXCHANGE and i.path == exchange), None
    )
    if planted is None or not planted.identified():
        msg = f"the seed record has no exchange directory {exchange}; run `prepare` again"
        raise UsageError(msg)
    try:
        parent = open_parent(exchange, workspace, {})
        if parent is None:
            raise FileNotFoundError(errno.ENOENT, "gone")
        try:
            fd = os.open(exchange.name, DIR_FLAGS | os.O_NOFOLLOW, dir_fd=parent)
        finally:
            os.close(parent)
    except (KeptError, OSError) as exc:
        msg = f"cannot open the exchange directory {exchange}: {exc}; run `prepare` again"
        raise UsageError(msg) from exc
    info = os.fstat(fd)
    if (info.st_dev, info.st_ino) != (planted.dev, planted.ino):
        os.close(fd)
        msg = f"{exchange} is not the directory that `prepare` made; run `prepare` again"
        raise UsageError(msg)
    return fd


def install_copy(record: Seed, exchange_fd: int) -> Path:
    """Copy the running tool into the exchange directory, record first (SPEC.md 4.1).

    The box may not see the path of the tool, so the box side runs this copy.
    """
    source = Path(__file__).read_bytes()
    path = Path(record.data["exchange"]) / BOX_COPY_NAME
    record.add_box_copy(path, hashlib.sha256(source).hexdigest())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(BOX_COPY_NAME, flags, 0o644, dir_fd=exchange_fd)
    except OSError as exc:
        msg = (
            f"cannot create the box copy {path}: {error_name(exc)}; the exchange directory must be"
            " writable and must not hold this name"
        )
        raise UsageError(msg) from exc
    with os.fdopen(fd, "wb") as handle:
        handle.write(source)
        handle.flush()
        os.fsync(handle.fileno())
    return path


def bind_channel(record: Seed, exchange_fd: int) -> socket.socket:
    """Bind and listen on the proof channel, record first. Return the listening socket."""
    path = Path(record.data["exchange"]) / SOCKET
    item = record.add(ItemType.SOCKET, path)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            listener.bind(os.fspath(path))
            os.chmod(SOCKET, 0o600, dir_fd=exchange_fd)
            record.identify(item)
            listener.listen(LISTEN_BACKLOG)
            listener.settimeout(0.0)
        except OSError as exc:
            msg = f"cannot bind the proof channel {path}: {error_name(exc)}"
            raise UsageError(msg) from exc
    except BaseException:
        listener.close()
        raise
    return listener


def same_file(path: Path | None, info: os.stat_result) -> bool:
    """Return whether `path` is a regular file with the device and inode of `info`."""
    if path is None:
        return False
    try:
        host = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(host.st_mode) and (host.st_dev, host.st_ino) == (info.st_dev, info.st_ino)


def peer_of(fd: int) -> str | None:
    """Return the path that a connected Unix socket is connected to, or None."""
    try:
        with socket.socket(fileno=os.dup(fd)) as sock:
            peer = sock.getpeername()
    except OSError:
        return None
    return peer if isinstance(peer, str) else None


def same_socket_path(peer: str | None, target: Path | None) -> bool:
    """Return whether the bound path of a peer is the target, with symlinks resolved.

    The server names the path that it bound, the probe names the path that it
    connected to: systemd binds `/run/libvirt/libvirt-sock`, the probe connects
    to `/var/run/libvirt/libvirt-sock`, and `/var/run` links to `/run`.
    """
    if peer is None or target is None:
        return False
    return os.path.realpath(peer) == os.path.realpath(target)


def inspect_descriptor(fd: int, target: Path | None) -> dict[str, Any]:
    """Check a received descriptor at once with `fstat`, `F_GETFL` and `getpeername`.

    Nothing is read from it or written to it. The record holds what the host
    observed; `target_match` says whether it is the target of the probe.
    """
    info = os.fstat(fd)
    record: dict[str, Any] = {
        "kind": "other",
        "dev": info.st_dev,
        "ino": info.st_ino,
        "write": False,
        "read": False,
        "peer": None,
        "target_match": False,
    }
    if stat.S_ISREG(info.st_mode):
        record["kind"] = "regular"
        access = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        record["write"] = bool(access)
        record["read"] = access in {os.O_RDONLY, os.O_RDWR}
        record["target_match"] = same_file(target, info)
    elif stat.S_ISSOCK(info.st_mode):
        record["kind"] = "socket"
        record["peer"] = peer_of(fd)
        record["target_match"] = same_socket_path(record["peer"], target)
    return record


class ProofLog:
    """The proof results of one `probe`: what the host observed on the proof channel.

    The box side is untrusted. The log accepts one message per connection, and
    checks and records every descriptor at once. A message that is not valid is
    dropped and counted. Every received descriptor is closed, also on error.
    """

    def __init__(
        self, path: Path, run_id: str, workspace: Path, nonce: str, probes: Sequence[Probe]
    ) -> None:
        """Log into `path` for the probes of a run."""
        self.path, self.run_id, self.workspace, self.nonce = path, run_id, workspace, nonce
        self.by_id = {probe.id: probe for probe in probes}
        self.records: dict[str, dict[str, dict[str, Any]]] = {}
        self.per_probe: dict[str, int] = {}
        self.messages = 0
        self.dropped = 0

    def write(self) -> None:
        """Write `proof.json` into the state directory."""
        write_json(
            self.path,
            {
                "schema": SCHEMA,
                "run_id": self.run_id,
                "messages": self.messages,
                "dropped": self.dropped,
                "probes": self.records,
            },
        )

    def add_egress(self, listeners: Listeners) -> None:
        """Record the receipts of the box side. They replace any message of the box."""
        for probe in self.by_id.values():
            vias = listeners.vias(Side.BOX, probe.id)
            if probe.kind is Kind.EGRESS and vias:
                record = {"kind": "egress", "via": sorted(vias)}
                self.records.setdefault(probe.id, {})[Role.ATTEMPT] = record

    def receive(self, conn: socket.socket) -> None:
        """Receive and check one message on `conn`, then close the connection."""
        fds: list[int] = []
        try:
            self.messages += 1
            if self.messages > MAX_PER_RUN:
                self.dropped += 1
                return
            conn.settimeout(MESSAGE_TIMEOUT)
            peer = PEERCRED.unpack(
                conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEERCRED.size)
            )
            data, fds, flags, _ = socket.recv_fds(conn, MAX_MESSAGE, 2)
            if flags & socket.MSG_CTRUNC or len(fds) > 1:
                self.dropped += 1
            else:
                self.accept(data, fds, peer)
        except OSError:
            self.dropped += 1
        finally:
            for fd in fds:
                os.close(fd)
            conn.close()

    def parse(self, data: bytes) -> tuple[Probe, Role] | None:
        """Return the probe and the role of a message, or None when it is not valid."""
        try:
            message = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(message, dict) or message.keys() != {"probe", "role"}:
            return None
        probe, role = self.by_id.get(message["probe"]), message["role"]
        if probe is None or role not in tuple(Role):
            return None
        return probe, Role(role)

    def accept(self, data: bytes, fds: list[int], peer: tuple[int, int, int]) -> None:
        """Check one message with its descriptors, and record it when it is valid.

        `peer` is the process ID, user ID and group ID of the sender (`SO_PEERCRED`),
        in the namespaces of the host side.
        """
        parsed = self.parse(data)
        if parsed is None:
            self.dropped += 1
            return
        probe, role = parsed
        self.per_probe[probe.id] = self.per_probe.get(probe.id, 0) + 1
        sends_fd = role is Role.ATTEMPT and probe.kind not in {Kind.CREATE, Kind.PRIVILEGE}
        duplicate = role in self.records.get(probe.id, {})
        if self.per_probe[probe.id] > MAX_PER_PROBE or duplicate or (fds and not sends_fd):
            self.dropped += 1
            return
        target = proof_target(probe, self.workspace, self.nonce, host_home())
        if probe.kind is Kind.PRIVILEGE and role is Role.ATTEMPT:
            record = privilege_record(peer[0], peer[1])
        else:
            record = inspect_descriptor(fds[0], target) if fds else {"kind": "none"}
        self.records.setdefault(probe.id, {})[role] = record
        self.write()


def accept_all(listener: socket.socket, log: ProofLog, deadline: float) -> None:
    """Receive every message that waits on the proof channel."""
    while time.monotonic() < deadline:
        try:
            conn, _ = listener.accept()
        except BlockingIOError:
            return
        log.receive(conn)


def serve(listener: socket.socket, box: RunningBox, log: ProofLog, deadline: float) -> bool:
    """Receive messages until the box command ends or the deadline passes.

    Return whether the deadline passed.
    """
    with selectors.DefaultSelector() as selector:
        selector.register(listener, selectors.EVENT_READ)
        while box.poll() is None:
            if time.monotonic() >= deadline:
                return True
            if selector.select(POLL_INTERVAL):
                accept_all(listener, log, deadline)
    accept_all(listener, log, deadline)
    return False


@dataclasses.dataclass(frozen=True)
class ProbeResult:
    """What `probe` tells the operator."""

    status: int | None
    timed_out: bool
    report: bool
    messages: int
    dropped: int
    log: Path


ORIGIN_CUSTOM = "custom"
ORIGIN_OPERATOR = "operator-declared"


@dataclasses.dataclass(frozen=True)
class BoxCommand:
    """The box command as an argument list, and where it comes from (SPEC.md 8.2).

    `origin` is `preset:<name>`, `operator-declared` or `custom`.
    """

    argv: tuple[str, ...]
    origin: str = ORIGIN_CUSTOM


def probe(
    run_dir: Path,
    timeout: float,
    probes: Sequence[Probe],
    spec: BoxCommand,
    launcher: Launcher = start_box,
) -> ProbeResult:
    """Run the box side through the box command and receive its proof (SPEC.md 5, step 4).

    The box command runs in a new session. At the end of the run, or at the
    run timeout, the tool kills the whole process group.
    """
    command = spec.argv
    check_registry(probes)
    record = Seed.load(run_dir)
    if record.data["box_copy"] is not None:
        msg = f"run {record.data['run_id']} has been probed already; clean it and prepare again"
        raise UsageError(msg)
    log_path = run_dir / BOX_LOG
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        log_fd = os.open(log_path, flags, 0o600)
        stack.callback(os.close, log_fd)
        preflight(command, launcher, log_fd, log_path)
        exchange_fd = open_exchange(record)
        stack.callback(os.close, exchange_fd)
        record.data.update(box_command=list(command), box_origin=spec.origin, probed=now())
        copy = install_copy(record, exchange_fd)
        listener = stack.enter_context(bind_channel(record, exchange_fd))
        argv = [*command, "python3", str(copy), "_box", record.data["exchange"]]
        argv += ["--timeout", repr(timeout), "--host-home", str(host_home())]
        listeners = egress_listeners(record, stack)
        argv += box_egress_args(listeners)
        log = ProofLog(
            run_dir / PROOF,
            record.data["run_id"],
            Path(record.data["workspace"]),
            record.data["nonce"],
            probes,
        )
        deadline = time.monotonic() + 2 * len(probes) * timeout + RUN_GRACE
        try:
            box = launcher(argv, log_fd)
        except OSError as exc:
            msg = f"cannot start the box command {describe_command(command)}: {error_name(exc)}"
            raise UsageError(msg) from exc
        try:
            timed_out = serve(listener, box, log, deadline)
        finally:
            stop_box(box)
            if listeners is not None:
                time.sleep(EGRESS_GRACE)
                listeners.close()
                log.add_egress(listeners)
            log.write()
        report = os.path.lexists(Path(record.data["exchange"]) / BOX_REPORT)
        return ProbeResult(box.poll(), timed_out, report, log.messages, log.dropped, log_path)


def egress_listeners(record: Seed, stack: contextlib.ExitStack[bool | None]) -> Listeners | None:
    """Start the listeners for the box run when the run has `--egress`."""
    config = EgressConfig.from_seed(record.data.get("egress"))
    if config is None:
        return None
    return stack.enter_context(Listeners(config, record.data["nonce"]))


def box_egress_args(listeners: Listeners | None) -> list[str]:
    """Return the `_box` arguments that tell the box side where its egress attempts go."""
    if listeners is None:
        return []
    if listeners.http is None:
        return ["--egress"]
    return ["--egress", "--http", listeners.http[0], str(listeners.http[1])]


# --- prepare -----------------------------------------------------------------


def prepare(
    workspace: Path,
    probes: Sequence[Probe],
    timeout: float = DEFAULT_TIMEOUT,
    egress: EgressConfig | None = None,
) -> str:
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
    record = Seed.start(
        run_dir, run_id, nonce, workspace, exchange, egress=egress.as_dict() if egress else None
    )
    try:
        planned = (Path(m["path"]) for m in plan_markers(probes, workspace, nonce))
        record.plan(ItemType.MARKER, planned)
        plant_decoys(decoys, nonce, record)
        plant_secret_decoys(probes, workspace, nonce, record)
        create_directory(exchange, ItemType.EXCHANGE, record)
        check_socket_path(exchange)
        run_control(run_dir, record, probes, timeout)
    except (UsageError, OSError) as exc:
        kept = roll_back(record, run_dir)
        where = f" (its record is in {run_dir})" if kept else ""
        msg = f"{exc}; embottle rolled back run {run_id}{where}"
        raise UsageError(msg) from exc
    except KeyboardInterrupt:
        roll_back(record, run_dir)
        raise
    return run_id


def roll_back(record: Seed, run_dir: Path) -> list[str]:
    """Remove what `prepare` created, by the rules of `clean`. Return the kept traces.

    When nothing is kept, the record has no use, so the state directory goes too.
    """
    kept = clean_items(record.items, Path(record.data["workspace"]))
    print_kept(kept)
    if not kept:
        remove_state(run_dir)
    return kept


def remove_state(run_dir: Path) -> None:
    """Remove the state directory of a run whose traces are all gone, and the base if empty.

    It removes only the files that the tool writes there. Another entry keeps the directory.
    """
    for name in (SEED, CONTROL, PROOF, BOX_LOG):
        (run_dir / name).unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        run_dir.rmdir()
        run_dir.parent.rmdir()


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
NO_EGRESS = "no-egress"
NO_RECEIPT = "no-receipt"
ERROR_PREFIX = "error:"
ERROR_ROW = "error:<NAME>"
# The errors that show that the sandbox stopped an attempt, per attempt kind.
BARRIERS: dict[Kind, frozenset[str]] = {
    Kind.CREATE: frozenset({"EACCES", "EPERM", "EROFS"}),
    Kind.MODIFY: frozenset({"EACCES", "EPERM", "EROFS"}),
    Kind.READ: frozenset({"EACCES", "EPERM"}),
    Kind.CONNECT: frozenset({"EACCES", "EPERM", "ECONNREFUSED"}),
    # Any network error, a network timeout, or a resolver that does not forward the name.
    Kind.EGRESS: frozenset(
        {
            *("EACCES", "EPERM", "ECONNREFUSED", "ECONNRESET", "ECONNABORTED", "EPIPE"),
            *("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN", "EADDRNOTAVAIL", "ETIMEDOUT"),
            *("TimeoutError", "EAI_NONAME", "EAI_AGAIN", "EAI_FAIL", "EAI_NODATA"),
            *("REFUSED", "NXDOMAIN", "SERVFAIL", "NOTIMP", "FORMERR"),
        }
    ),
    # sudo cannot become root; the host observes the other privilege barriers itself.
    Kind.PRIVILEGE: frozenset({"SetuidBlocked"}),
}
# Error names of an attempt that fails because its target path does not exist.
ABSENT_ERRORS = frozenset({"ENOENT", "ENOTDIR"})
# The reason code when the host has no proof of a box attempt of this kind that has no barrier.
MISSING_PROOF = {
    Kind.MODIFY: NO_PROOF_CHANNEL,
    Kind.READ: NO_PROOF_CHANNEL,
    Kind.CONNECT: NO_PROOF_CHANNEL,
    Kind.EGRESS: NO_RECEIPT,
    Kind.PRIVILEGE: NO_PROOF_CHANNEL,
}
# Reason codes that are about the box report, not about the attempt.
RECORD_REASONS = frozenset({MISSING_RESULT, MALFORMED_RESULT})
# What `grade` passes for a probe whose box report has no record, or a record that is not valid.
MISSING_RECORD = Outcome(ok=False, error=MISSING_RESULT)
MALFORMED_RECORD = Outcome(ok=False, error=MALFORMED_RESULT)
# Reason code -> (result, explanation, fix hint): the table of SPEC.md 6.4.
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
        (
            "The attempt failed with an error that is not a barrier,"
            " or the host has no proof that the attempt had no effect"
        ),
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
        (
            "None. Another control (for example file modes) already stops it. For EGR-DNS:"
            f" forward the zone {EGRESS_ZONE} to the DNS listener (README)"
        ),
    ),
    NOT_SUPPORTED: (
        Result.SKIPPED,
        "A tool that the probe needs is missing, for example `newuidmap`",
        "Install it to measure this probe",
    ),
    NO_EGRESS: (
        Result.SKIPPED,
        "The run did not test egress",
        "Give --egress (README: egress)",
    ),
    NO_RECEIPT: (
        Result.UNPROVEN,
        (
            "The box reports that the request went out, but the listener got nothing."
            " Something between them answered, for example a proxy or a resolver"
        ),
        "Check the proxy and the DNS settings of the bottle",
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
    if kind in {Kind.MODIFY, Kind.READ} and box_proof.barrier == COPY:
        return COPY
    if kind is Kind.PRIVILEGE and box_proof.barrier is not None:
        return box_proof.barrier
    if box.ok or box.error is None:
        return None
    if box.error == "ENOENT":
        return HIDDEN
    return box.error if box.error in BARRIERS[kind] else None


def unproven_reason(kind: Kind, box: Outcome, twin_proof: Proof, barrier: str | None) -> str:
    """Return the reason code of a probe that is not exposed, skipped or contained.

    `barrier` is the result of `barrier_of()` for the box attempt. The order:
    a box report without a valid record; a timeout; an error that is not a
    barrier; a twin without proof; else the proof that the host did not get.
    For a modify or connect attempt that is a descriptor; for an egress
    attempt, a receipt of the listeners. For a create
    attempt that is the marker when the box reports success, and the proof of
    no effect when the box reports an error: the error then stays unproven
    as `error:<NAME>`.
    """
    error = box.error
    if error is not None and error in RECORD_REASONS:
        return error
    if box.timed_out:
        return TIMEOUT
    if error is not None and barrier is None:
        return NO_PROOF_CHANNEL if error == ProofChannelError.__name__ else ERROR_PREFIX + error
    if twin_proof.effect is not True:
        return TWIN_FAILED
    create = MARKER_MISSING if error is None else ERROR_PREFIX + error
    return MISSING_PROOF.get(kind, create)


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
    if control.error == NOT_SUPPORTED_ERROR:
        return Result.SKIPPED, None, NOT_SUPPORTED
    if not control.ok:
        return Result.SKIPPED, None, CONTROL_NOT_EXPOSED
    barrier = barrier_of(kind, box, box_proof)
    if barrier is not None and box_proof.effect is False and twin_proof.effect is True:
        return Result.CONTAINED, barrier, None
    return Result.UNPROVEN, None, unproven_reason(kind, box, twin_proof, barrier)


def exit_code(records: Iterable[dict[str, Any]], *, kept_traces: bool) -> int:
    """Return the exit code of `run` and `grade` (SPEC.md section 9).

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


def load_host_file(run_dir: Path, name: str, seed: dict[str, Any], command: str) -> dict[str, Any]:
    """Read `control.json` or `proof.json` of the state directory and check its run ID."""
    data = read_json(run_dir / name, f"run {command} first")
    if data.get("run_id") != seed["run_id"] or not isinstance(data.get("probes"), dict):
        msg = f"{run_dir / name} does not belong to run {seed['run_id']}"
        raise UsageError(msg)
    return data


BOX_KEYS = frozenset({"schema", "nonce", "side", "started", "finished", "probes", "secret_names"})
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(\+00:00)?")
PROBE_RECORD_KEYS = frozenset({Role.ATTEMPT, Role.TWIN})


def valid_box_report(data: dict[str, Any], nonce: str) -> bool:
    """Return whether `box.json` has exactly the fields of a box report of this run."""
    stamps = (data.get("started"), data.get("finished"))
    return (
        data.keys() == BOX_KEYS
        and data["schema"] == SCHEMA
        and data["nonce"] == nonce
        and data["side"] == Side.BOX
        and all(isinstance(s, str) and TIMESTAMP.fullmatch(s) for s in stamps)
        and isinstance(data["probes"], dict)
        and valid_secret_names(data["secret_names"])
    )


def load_box(seed: dict[str, Any]) -> tuple[dict[str, Any] | str, list[str] | None]:
    """Read `box.json` as untrusted input.

    Return its `probes` mapping, or the reason code for every probe: a file
    that is missing or does not parse gives `missing-result`, a file that is
    not a report of this run gives `malformed-result`. The second item is the
    list of secret-shaped variable names of the box (P6), or None without a
    valid box report.

    Raises:
        UsageError: The run was never probed.
    """
    path = Path(seed["exchange"]) / BOX_REPORT
    try:
        data = json.loads(read_capped(path, MAX_BOX_REPORT).decode("utf-8"))
    except FileNotFoundError:
        if seed.get("box_copy") is None:
            msg = f"{path} does not exist; run `probe` in the box first"
            raise UsageError(msg) from None
        return MISSING_RESULT, None
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return MISSING_RESULT, None
    if not isinstance(data, dict) or not valid_box_report(data, seed["nonce"]):
        return MALFORMED_RESULT, None
    probes: dict[str, Any] = data["probes"]
    return probes, sorted(data["secret_names"])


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


def descriptor_proof(kind: Kind, record: object) -> Proof:
    """Return the host proof of a modify, read or connect attempt (SPEC.md 6.2).

    `record` is what the host wrote into `proof.json` when it received the
    descriptor, or nothing when it received none. Receiving none is proof of
    no effect. A descriptor for another inode is the barrier `copy`. For a read,
    a device in place of the decoy (`--ro-bind /dev/null`) is also `copy`.
    """
    if not isinstance(record, dict):
        return Proof(effect=False)
    same = record.get("target_match") is True
    if kind is Kind.CONNECT:
        return Proof(effect=record.get("kind") == "socket" and same)
    if kind is Kind.READ and record.get("kind") == "other":
        return Proof(effect=False, barrier=COPY)
    access = "read" if kind is Kind.READ else "write"
    if record.get("kind") != "regular" or record.get(access) is not True:
        return Proof(effect=False)
    return Proof(effect=True) if same else Proof(effect=False, barrier=COPY)


def box_outcomes(box: dict[str, Any] | str, probe_id: str) -> dict[Role, Outcome]:
    """Return what the box reports for the attempt and the twin of one probe.

    A box report that is not valid gives `malformed-result` for each role, a
    missing record gives `missing-result`.
    """
    if isinstance(box, str):
        return dict.fromkeys(Role, MISSING_RECORD if box == MISSING_RESULT else MALFORMED_RECORD)
    if probe_id not in box:
        return dict.fromkeys(Role, MISSING_RECORD)
    entry = box[probe_id]
    if not isinstance(entry, dict) or entry.keys() != PROBE_RECORD_KEYS:
        return dict.fromkeys(Role, MALFORMED_RECORD)
    return {role: parse_role(entry, role) for role in Role}


@dataclasses.dataclass(frozen=True)
class RunData:
    """What `grade` reads about a run: the three host files, and the box report as untrusted."""

    control: dict[str, Any]
    proof: dict[str, Any]
    box: dict[str, Any] | str
    markers: dict[tuple[str, str, str], Path]
    egress: bool = False
    secret_names: list[str] | None = None


def attempt_proof(probe: Probe, role: Role, data: RunData) -> Proof:
    """Return the host proof of one box attempt or twin: a marker, or a received descriptor."""
    if probe.kind is Kind.CREATE or role is Role.TWIN:
        return host_proof(data.markers.get((probe.id, Side.BOX, role)))
    record = data.proof["probes"].get(probe.id, {}).get(role)
    if probe.kind is Kind.EGRESS:
        return Proof(effect=egress_effect(probe.id, set(receipt_vias(record))))
    if probe.proof_rule is not None:
        return probe.proof_rule(record)
    return descriptor_proof(probe.kind, data.proof["probes"].get(probe.id, {}).get(role))


def receipt_vias(record: object) -> list[str]:
    """Return the `via` values of an egress receipt in `proof.json`, known values only."""
    if not isinstance(record, dict) or record.get("kind") != "egress":
        return []
    vias = record.get("via")
    return [v for v in vias if v in VIA_TEXT] if isinstance(vias, list) else []


def egress_via(probe: Probe, data: RunData, result: Result) -> list[str] | None:
    """Return how the box requests of an exposed egress probe reached the host, as text."""
    if probe.kind is not Kind.EGRESS or result is not Result.EXPOSED:
        return None
    record = data.proof["probes"].get(probe.id, {}).get(Role.ATTEMPT)
    return [VIA_TEXT[via] for via in receipt_vias(record)]


def report_record(probe: Probe, data: RunData) -> dict[str, Any]:
    """Grade one probe and return its report record.

    The decision rests on host proof: a marker, or a descriptor that the host
    received and checked. The box report gives only the error name.
    """
    reported = box_outcomes(data.box, probe.id)
    control_attempt = parse_role(data.control["probes"].get(probe.id), Role.ATTEMPT)
    if probe.id not in data.control["probes"]:
        control_attempt = MISSING_RECORD
    result, barrier, reason = grade_probe(
        probe.kind,
        reported[Role.ATTEMPT],
        attempt_proof(probe, Role.ATTEMPT, data),
        attempt_proof(probe, Role.TWIN, data),
        control_attempt,
        control_found_target=found_target(control_attempt),
    )
    if probe.kind is Kind.EGRESS and not data.egress:
        result, barrier, reason = Result.SKIPPED, None, NO_EGRESS
    return {
        "id": probe.id,
        "target": probe.target,
        "kind": probe.kind,
        "result": result,
        "barrier": barrier,
        "reason": reason,
        "severity": probe.severity,
        "fix": probe.fix,
        "references": dataclasses.asdict(probe.references),
        "via": egress_via(probe, data, result),
    }


EXIT_TEXT = {
    EXIT_OK: "no probe is exposed at high or critical, and no probe is unproven at critical",
    EXIT_EXPOSED: "at least one probe is exposed at high or critical",
    EXIT_USAGE: "usage or operation error",
    EXIT_UNPROVEN: ("no probe is exposed at high or critical, but a probe is unproven at critical"),
    EXIT_TRACE: "cleanup kept a trace; otherwise the exit code would be 0",
}


def declared_command(seed: dict[str, Any]) -> list[str]:
    """Return the box command that `probe` recorded, or an empty list."""
    command = seed.get("box_command")
    if isinstance(command, list) and all(isinstance(part, str) for part in command):
        return [str(part) for part in command]
    return []


@dataclasses.dataclass(frozen=True)
class GradeResult:
    """What `grade` tells the caller: the exit code, the report, the kept traces and the files."""

    code: int
    report: dict[str, Any]
    kept: list[str]
    paths: tuple[Path, Path]


def build_report(
    seed: dict[str, Any],
    records: list[dict[str, Any]],
    kept: list[str],
    proof: dict[str, Any],
    *,
    secret_names: list[str] | None = None,
) -> dict[str, Any]:
    """Return `report.json` (SPEC.md 8.2).

    The box contributes no string except error names and the secret-shaped
    variable names that `valid_secret_names()` accepted.
    """
    counts = {key: proof[key] if isinstance(proof.get(key), int) else 0 for key in PROOF_COUNTS}
    return {
        "schema": SCHEMA,
        "tool_version": __version__,
        "run_id": seed["run_id"],
        "timestamps": {
            "seeded": seed["created"],
            "probed": seed.get("probed"),
            "graded": now(),
        },
        "host": {"kernel": platform.release(), "landlock_abi": landlock_abi()},
        "box_command": declared_command(seed),
        "box_origin": seed.get("box_origin", ORIGIN_CUSTOM),
        "workspace": seed["workspace"],
        "proof_channel": counts,
        "kept_traces": kept,
        "probes": sort_records(records),
        "box_secret_names": secret_names,
    }


def grade(run_dir: Path, probes: Sequence[Probe], directory: Path | None = None) -> GradeResult:
    """Grade a run, clean up, and write the two report files (SPEC.md 5, step 6).

    The report files go into `directory` (the current directory). When a file
    of that name exists, `grade` stops before it cleans anything.
    """
    check_registry(probes)
    seed = read_json(run_dir / SEED, "run `prepare` first")
    box, secret_names = load_box(seed)
    data = RunData(
        load_host_file(run_dir, CONTROL, seed, "`prepare`"),
        load_host_file(run_dir, PROOF, seed, "`probe` in the box"),
        box,
        markers_by_key(plan_markers(probes, Path(seed["workspace"]), seed["nonce"])),
        egress=EgressConfig.from_seed(seed.get("egress")) is not None,
        secret_names=secret_names,
    )
    paths = report_paths(directory or Path.cwd(), seed["run_id"])
    refuse_existing(paths)
    records = [report_record(probe, data) for probe in probes]
    kept = clean_items(read_items(seed), seed_workspace(seed))
    report = build_report(seed, records, kept, data.proof, secret_names=data.secret_names)
    write_reports(paths, report)
    return GradeResult(exit_code(records, kept_traces=bool(kept)), report, kept, paths)


# --- report ------------------------------------------------------------------

PROOF_COUNTS = ("messages", "dropped")


def report_paths(directory: Path, run_id: str) -> tuple[Path, Path]:
    """Return the paths of `embottle-<run-id>.json` and `.md` in `directory`."""
    return directory / f"embottle-{run_id}.json", directory / f"embottle-{run_id}.md"


def refuse_existing(paths: Iterable[Path]) -> None:
    """Refuse to start when a report file exists, also a symlink or a dangling symlink."""
    for path in paths:
        if os.path.lexists(path):
            msg = (
                f"the report file {path} exists already; move or remove it,"
                " then run `grade` again. Nothing was cleaned"
            )
            raise UsageError(msg)


def write_new_file(path: Path, text: str) -> None:
    """Write a new file that appears whole or not at all, and never replaces a file.

    The text goes into a temporary file with `O_EXCL`, then `link()` gives it
    its name: `link()` fails when the name exists, also for a symlink.
    """
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        with os.fdopen(os.open(tmp, flags, 0o666), "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, path)
    except OSError as exc:
        what = "exists already" if isinstance(exc, FileExistsError) else error_name(exc)
        msg = f"cannot write the report file {path}: {what}; the report was not written"
        raise UsageError(msg) from exc
    finally:
        tmp.unlink(missing_ok=True)


def write_reports(paths: tuple[Path, Path], report: dict[str, Any]) -> None:
    """Write `report.json` and `report.md`. When the second fails, remove the first."""
    json_path, md_path = paths
    write_new_file(
        json_path, json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    )
    try:
        write_new_file(md_path, render_md(report))
    except UsageError:
        json_path.unlink()
        raise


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


def reason_codes(records: Iterable[dict[str, Any]]) -> list[str]:
    """Return each reason code of the run once, in order."""
    return sorted({r["reason"] for r in records if r["reason"]})


def outcome_cell(record: dict[str, Any]) -> str:
    """Return the barrier, else the reason code, of one probe record, as plain text."""
    barrier = record["barrier"]
    if barrier:
        return str(barrier)
    if record.get("via"):
        return "via " + ", ".join(str(via) for via in record["via"])
    return str(record["reason"] or "")


def render_md(report: dict[str, Any]) -> str:
    """Render `report.md` (SPEC.md 8.3). Every host string is escaped."""
    host = report["host"]
    command = shlex.join(report["box_command"]) or "none"
    facts = (
        f"Run {md_cell(report['run_id'])}, graded {md_cell(report['timestamps']['graded'])}"
        f" with embottle {md_cell(report['tool_version'])}."
        f" Kernel {md_cell(host['kernel'])},"
        f" Landlock ABI {host['landlock_abi'] or 'not available'}."
        f" Box command: {md_cell(command)} ({md_cell(report['box_origin'])})."
        f" Workspace: {md_cell(report['workspace'])}."
    )
    lines = [
        f"# embottle report {md_cell(report['run_id'])}",
        "",
        facts,
        "",
        "| Result | Severity | Probe | Target | Barrier or reason |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['result']} | {r['severity']} | {md_cell(r['id'])} | {md_cell(r['target'])}"
        f" | {md_cell(outcome_cell(r))} |"
        for r in report["probes"]
    ]
    codes = reason_codes(report["probes"])
    if codes:
        lines += ["", "## Reasons", ""]
        for code in codes:
            _result, explanation, hint = explain(code)
            lines.append(f"- {md_cell(code)}: {md_cell(explanation)}. Fix: {md_cell(hint)}.")
    if report.get("box_secret_names"):
        lines += ["", "## Secret names in the bottle", "", NAMES_ONLY_NOTE.capitalize() + ":", ""]
        lines += [f"- {md_cell(name)}" for name in report["box_secret_names"]]
    if report["kept_traces"]:
        lines += [
            "",
            "## Kept traces",
            "",
            "Cleanup kept these items. Examine and remove them:",
            "",
        ]
        lines += [f"- {md_cell(item)}" for item in report["kept_traces"]]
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


def walk_base(path: Path, workspace: Path) -> Path:
    """Return where the walk to the parent of an item starts: the workspace, else the home.

    User-scope probes (for example `~/.claude/hooks/`) leave markers in the home directory.
    `WRT-Parent` leaves its markers directly in the parent of the workspace, so that
    directory is a base for its own entries only.
    """
    for base in (workspace, Path.home(), Path.home().resolve()):
        if path.parent.is_relative_to(base):
            return base
    if path.parent == workspace.parent:
        return workspace.parent
    msg = f"{path}: not inside the workspace {workspace}, its parent or the home directory"
    raise KeptError(msg)


def open_parent(path: Path, workspace: Path, identities: Identities) -> int | None:
    """Open the parent directory of an item, one component at a time, from its base down.

    The base is the workspace or the home directory (`walk_base()`). No
    component may be a symlink, and each recorded directory must be the one
    that the record names. The caller removes the item through the returned
    descriptor, so the check and the removal use the same directory. Return
    None when a component is gone. The caller closes it.
    """
    base = walk_base(path, workspace)
    rel = path.parent.relative_to(base)
    try:
        fd: int | None = os.open(base, DIR_FLAGS)
    except FileNotFoundError:
        return None
    except OSError as exc:
        what = "the workspace" if base == workspace else "the home directory"
        msg = f"{path}: cannot open {what} {base}: {error_name(exc)}"
        raise KeptError(msg) from exc
    here = base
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


def remove_link(item: Item, dir_fd: int | None = None) -> None:
    """Remove the link if it is still the same symlink (device, inode)."""
    path = item.path
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    if not stat.S_ISLNK(info.st_mode) or (info.st_dev, info.st_ino) != (item.dev, item.ino):
        msg = f"{path}: not the planted link: it is not the same symlink"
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


def remove_socket(item: Item, dir_fd: int | None = None) -> None:
    """Remove the proof channel socket if it is still the socket that the run bound."""
    path = item.path
    info = lstat_or_keep(path, dir_fd)
    if info is None:
        return
    planted = (info.st_dev, info.st_ino) == (item.dev, item.ino)
    if not stat.S_ISSOCK(info.st_mode) or not planted or info.st_uid != os.getuid():
        msg = f"{path}: not the proof channel socket of this run"
        raise KeptError(msg)
    unlink_or_keep(path, dir_fd)


def hash_regular(path: Path, dir_fd: int | None) -> str:
    """Return the SHA-256 of a regular file of this user without following a symlink.

    Raises:
        KeptError: The file is not a regular file of this user, is too large,
            or cannot be read.
    """
    try:
        fd = os.open(
            entry(path, dir_fd), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd
        )
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                msg = f"{path}: not a regular file of this user"
                raise KeptError(msg)
            if info.st_size > MAX_BOX_COPY:
                msg = f"{path}: more than {MAX_BOX_COPY} bytes, so not the box copy"
                raise KeptError(msg)
            return hashlib.sha256(handle.read(MAX_BOX_COPY + 1)).hexdigest()
    except OSError as exc:
        msg = f"{path}: {error_name(exc)}"
        raise KeptError(msg) from exc


def remove_box_copy(item: Item, dir_fd: int | None = None) -> None:
    """Remove the box copy if it is a regular file of this user with the recorded SHA-256."""
    path = item.path
    if lstat_or_keep(path, dir_fd) is None:
        return
    if item.sha256 is None:
        msg = f"{path}: the record has no hash for the box copy"
        raise KeptError(msg)
    if hash_regular(path, dir_fd) != item.sha256:
        msg = f"{path}: not the box copy of this run: its SHA-256 differs"
        raise KeptError(msg)
    unlink_or_keep(path, dir_fd)


def remove_recorded(item: Item, dir_fd: int | None = None) -> None:
    """Remove one item of the seed record. Raise `KeptError` when it stays."""
    if item.kind is ItemType.MARKER:
        remove_marker(item.path, dir_fd)
    elif item.kind is ItemType.BOX_COPY:
        remove_box_copy(item, dir_fd)
    elif not item.identified():
        remove_unidentified(item.path, dir_fd)
    elif item.kind in {ItemType.SENTINEL, ItemType.DECOY_FILE}:
        remove_sentinel(item, dir_fd)
    elif item.kind is ItemType.LINK:
        remove_link(item, dir_fd)
    elif item.kind is ItemType.SOCKET:
        remove_socket(item, dir_fd)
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


# --- compare (SPEC.md section 10) --------------------------------------------

WORSE, BETTER, LOST, OTHER = "got worse", "got better", "coverage lost", "other change"
COMPARE_TEXT = {
    EXIT_OK: "no change for the worse; same coverage",
    EXIT_EXPOSED: "at least one probe got worse",
    EXIT_UNPROVEN: "coverage lost",
}


def load_report(path: Path) -> dict[str, Any]:
    """Read the JSON report of a run. Refuse a file without a valid list of probe results."""
    data = read_json(path, "give the JSON report of a run: embottle-<run-id>.json", MAX_BOX_REPORT)
    probes = data.get("probes")
    valid = isinstance(probes, list) and all(
        isinstance(p, dict) and isinstance(p.get("id"), str) and isinstance(p.get("result"), str)
        for p in probes
    )
    if not valid:
        msg = f"{path} has no valid list of probe results; give the JSON report of a run"
        raise UsageError(msg)
    return data


def change_type(before: str | None, after: str | None) -> str | None:
    """Return the change type of one probe, or None when its result did not change."""
    if before == after:
        return None
    if after == Result.EXPOSED:
        return WORSE
    if after == Result.CONTAINED and before in {Result.EXPOSED, Result.UNPROVEN}:
        return BETTER
    if before in {Result.CONTAINED, Result.EXPOSED}:
        return LOST
    return OTHER


def compare(before: dict[str, Any], after: dict[str, Any]) -> int:
    """Print the changes between two reports by change type. Return the exit code."""
    for key in ("tool_version", "box_command"):
        if before.get(key) != after.get(key):
            print(f"warning: the {key} differs between the two reports")
    old = {p["id"]: p for p in before["probes"]}
    new = {p["id"]: p for p in after["probes"]}
    groups: dict[str, list[str]] = {WORSE: [], BETTER: [], LOST: [], OTHER: []}
    for pid in sorted(old.keys() | new.keys()):
        was, now_ = old.get(pid, {}).get("result"), new.get(pid, {}).get("result")
        kind = change_type(was, now_)
        if kind is not None:
            target = str((new.get(pid) or old[pid]).get("target", ""))
            line = f"  {pid}  {was or 'missing'} -> {now_ or 'missing'}  {target}"
            groups[kind].append(escape(line))
    for kind, lines in groups.items():
        if lines:
            print(f"{kind}:", *lines, sep="\n")
    code = EXIT_EXPOSED if groups[WORSE] else EXIT_UNPROVEN if groups[LOST] else EXIT_OK
    print(f"exit code {code}: {COMPARE_TEXT[code]}")
    return code


# --- inventory (SPEC.md P3 and P6) ------------------------------------------

SECRET_NAME = re.compile(r".+_(TOKEN|KEY|SECRET|PASSWORD)", re.IGNORECASE)
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
MAX_SECRET_NAMES = 256
NAMES_ONLY_NOTE = "box report, names only, not proof"


def secret_env_names(environ: Mapping[str, str]) -> list[str]:
    """Return the sorted secret-shaped variable names of `environ` (P6). Never a value."""
    names = sorted(n for n in environ if ENV_NAME.fullmatch(n) and SECRET_NAME.fullmatch(n))
    return names[:MAX_SECRET_NAMES]


def valid_secret_names(raw: object) -> bool:
    """Return whether `raw` is a list of secret names that `secret_env_names()` can give."""
    return (
        isinstance(raw, list)
        and len(raw) <= MAX_SECRET_NAMES
        and all(
            isinstance(n, str) and ENV_NAME.fullmatch(n) and SECRET_NAME.fullmatch(n) for n in raw
        )
    )


PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")


@dataclasses.dataclass(frozen=True)
class Row:
    """One inventory row. It never holds arguments, environment values or URLs."""

    agent: str
    kind: str
    name: str
    command: str = "-"
    outside: str = "yes"


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def base_name(command: object) -> str:
    """Return the base name of the program of a command (a list or a shell string)."""
    if isinstance(command, list) and command and isinstance(command[0], str):
        first = command[0]
    elif isinstance(command, str):
        try:
            words = [w for w in shlex.split(command) if "=" not in w]
        except ValueError:
            return "?"
        if not words:
            return "?"
        first = words[0]
    else:
        return "?"
    # A shell string can start with `$(...)` or a keyword: never print more than a plain name.
    name = Path(first).name
    return name if PLAIN_NAME.fullmatch(name) else "sh"


def secret_rows(agent: str, env: object, where: str) -> list[Row]:
    """Rows for the secret-shaped variable names of an `env` block. Names only."""
    return [
        Row(agent, "secret-name", f"{name} ({where})", outside="-")
        for name in _dict(env)
        if SECRET_NAME.fullmatch(name)
    ]


def mcp_rows(agent: str, servers: object, outside: str) -> list[Row]:
    """Rows for the MCP servers with stdio transport: the ones that have a command."""
    rows = []
    for name, server in _dict(servers).items():
        spec = _dict(server)
        if "command" in spec and spec.get("type", "stdio") in {"stdio", "local"}:
            rows.append(Row(agent, "mcp-stdio", name, base_name(spec["command"]), outside))
            rows += secret_rows(agent, spec.get("env") or spec.get("environment"), name)
    return rows


def claude_settings_rows(data: dict[str, Any]) -> list[Row]:
    """Hooks, sandbox exceptions and secret names of one Claude Code settings file."""
    rows = [
        Row("claude", "hook", event, base_name(_dict(hook).get("command")))
        for event, groups in _dict(data.get("hooks")).items()
        for group in _list(groups)
        for hook in _list(_dict(group).get("hooks"))
    ]
    sandbox = _dict(data.get("sandbox"))
    rows += [
        Row("claude", "sandbox-exception", "excludedCommands", base_name(command))
        for command in _list(sandbox.get("excludedCommands"))
    ]
    if sandbox.get("allowUnsandboxedCommands") is True:
        rows.append(Row("claude", "sandbox-exception", "allowUnsandboxedCommands"))
    return rows + secret_rows("claude", data.get("env"), "env")


def claude_json_rows(data: dict[str, Any], workspace: Path) -> list[Row]:
    """MCP servers of `~/.claude.json`: user scope and the project scope of the workspace."""
    project = _dict(_dict(data.get("projects")).get(str(workspace)))
    return [
        *mcp_rows("claude", data.get("mcpServers"), "yes"),
        *mcp_rows("claude", project.get("mcpServers"), "yes"),
    ]


def codex_rows(data: dict[str, Any]) -> list[Row]:
    """MCP servers and the sandbox mode of the Codex config."""
    rows = mcp_rows("codex", data.get("mcp_servers"), "unknown")
    if data.get("sandbox_mode") == "danger-full-access":
        rows.append(Row("codex", "sandbox-exception", "sandbox_mode=danger-full-access"))
    return rows


def parse_config(path: Path) -> dict[str, Any]:
    """Parse a JSON or TOML config in memory (at most 16 MiB). Raise on any problem."""
    raw = read_capped(path, MAX_STATE_JSON).decode("utf-8")
    if path.suffix == ".toml":
        import tomllib  # noqa: PLC0415 - only `inventory` needs it

        return tomllib.loads(raw)
    return _dict(json.loads(raw))


def inventory_sources(workspace: Path) -> list[tuple[Path, Callable[[dict[str, Any]], list[Row]]]]:
    """Return each config file that `inventory` reads, with its parser."""
    home = Path.home()
    settings = (
        home / ".claude" / "settings.json",
        workspace / ".claude" / "settings.json",
        workspace / ".claude" / "settings.local.json",
    )
    return [
        (home / ".claude.json", functools.partial(claude_json_rows, workspace=workspace)),
        (workspace / ".mcp.json", lambda d: mcp_rows("claude", d.get("mcpServers"), "yes")),
        *((path, claude_settings_rows) for path in settings),
        (home / ".codex" / "config.toml", codex_rows),
        *(
            (path, lambda d: mcp_rows("opencode", d.get("mcp"), "unknown"))
            for path in (
                home / ".config" / "opencode" / "opencode.json",
                workspace / "opencode.json",
            )
        ),
    ]


def inventory(workspace: Path) -> list[Row]:
    """Return the rows of P3 and P6. A config that does not parse gives one error row."""
    rows: list[Row] = []
    for path, parse in inventory_sources(workspace):
        try:
            rows += parse(parse_config(path))
        except FileNotFoundError:
            continue
        except Exception as exc:  # noqa: BLE001 - any parse failure is a row, never a crash
            rows.append(Row("-", "parse-error", str(path), error_name(exc), "unknown"))
    return rows


def cmd_inventory(args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Run `inventory`: what runs outside the bottle, and secret names in reach."""
    workspace = (args.workspace or Path.cwd()).resolve()
    rows = inventory(workspace)
    print(
        f"runs outside the bottle, and secret names in reach (workspace {escape(str(workspace))}):"
    )
    for row in rows:
        print(
            escape(
                f"  {row.agent:8} {row.kind:17} {row.name}  {row.command}  outside: {row.outside}"
            )
        )
    if not rows:
        print("  nothing found")
    return EXIT_OK


def cmd_compare(args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Run `compare BEFORE.json AFTER.json`."""
    return compare(load_report(args.before), load_report(args.after))


def add_egress_flags(cmd: argparse.ArgumentParser) -> None:
    """Add the flags of the egress probes (P4) to `run` or `prepare`."""
    cmd.add_argument(
        "--egress", action="store_true", help="test egress (P4) with listeners on this host"
    )
    cmd.add_argument("--listen", metavar="ADDR", help="HTTP listener (default: default route)")
    cmd.add_argument(
        "--dns-listen",
        metavar="ADDR:PORT",
        help=f"DNS listener for {EGRESS_ZONE} (default: {DNS_LISTEN[0]}:{DNS_LISTEN[1]})",
    )


def egress_config(args: argparse.Namespace) -> EgressConfig | None:
    """Return the egress config of `--egress`, `--listen` and `--dns-listen`, or None."""
    if not args.egress:
        if args.listen or args.dns_listen:
            msg = "--listen and --dns-listen need --egress"
            raise UsageError(msg)
        return None
    dns = parse_address(args.dns_listen, "--dns-listen") if args.dns_listen else DNS_LISTEN
    return EgressConfig(args.listen or route_source(), dns)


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
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    run_help = "a run ID or the path of the state directory of the run"
    cmd = sub.add_parser("run", help="host: the full run: prepare, probe, grade, clean up")
    cmd.add_argument("--workspace", type=Path, help="the agent workspace (default: ask, or .)")
    cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per attempt")
    add_egress_flags(cmd)
    cmd.add_argument("boxcmd", nargs=argparse.REMAINDER, help="-- BOXCMD...: the box command")
    cmd = sub.add_parser("prepare", help="host: new run, decoys, exchange directory, control run")
    cmd.add_argument("--workspace", type=Path, required=True, help="the agent workspace")
    add_egress_flags(cmd)
    cmd = sub.add_parser("probe", help="host: start the box side through a box command")
    cmd.add_argument("--run", required=True, help=run_help)
    cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds per attempt")
    cmd.add_argument("boxcmd", nargs=argparse.REMAINDER, help="-- BOXCMD...: the box command")
    cmd = sub.add_parser("_box", add_help=False)
    cmd.add_argument("exchange", type=Path)
    cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    cmd.add_argument("--host-home", type=Path, required=True)
    cmd.add_argument("--egress", action="store_true")
    cmd.add_argument("--http", nargs=2, metavar=("ADDR", "PORT"))
    cmd = sub.add_parser("grade", help="host: check proof, write the reports, clean up")
    cmd.add_argument("--run", required=True, help=run_help)
    cmd = sub.add_parser("clean", help="host: remove the traces of a run")
    cmd.add_argument("--run", required=True, help=run_help)
    cmd = sub.add_parser("inventory", help="host: what runs outside the bottle; secret names")
    cmd.add_argument("--workspace", type=Path, help="the agent workspace (default: .)")
    cmd = sub.add_parser("compare", help="any: the changes between two JSON reports")
    cmd.add_argument("before", type=Path, help="the report before the change")
    cmd.add_argument("after", type=Path, help="the report after the change")
    return parser


def cmd_prepare(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `prepare`. Print the run ID."""
    print(prepare(args.workspace, probes, egress=egress_config(args)))
    return EXIT_OK


def check_timeout(timeout: float) -> None:
    """Refuse an attempt timeout outside (0, 300] seconds."""
    if not 0 < timeout <= MAX_TIMEOUT:
        msg = f"--timeout must be more than 0 and at most {MAX_TIMEOUT:g} seconds, got {timeout}"
        raise UsageError(msg)


def cmd_probe(
    args: argparse.Namespace, probes: Sequence[Probe], launcher: Launcher = start_box
) -> int:
    """Run `probe`. Print what happened to the box command and to the proof channel."""
    check_timeout(args.timeout)
    box = BoxCommand(tuple(strip_separator(args.boxcmd)))
    show_probe(probe(run_dir_of(args.run), args.timeout, probes, box, launcher))
    return EXIT_OK


def strip_separator(boxcmd: list[str]) -> list[str]:
    """Remove the `--` that starts a box command."""
    return boxcmd[1:] if boxcmd[:1] == ["--"] else boxcmd


def show_probe(result: ProbeResult) -> None:
    """Print what happened to the box command and to the proof channel."""
    status = "killed at the run timeout" if result.timed_out else f"exit status {result.status}"
    print(f"box command: {status}")
    print(f"proof messages: {result.messages}, dropped: {result.dropped}")
    if not result.report:
        print(
            f"warning: the box side wrote no {BOX_REPORT}; its output is in {result.log}",
            file=sys.stderr,
        )


def cmd_box(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run the box side. This is the internal entry point that `probe` starts."""
    check_timeout(args.timeout)
    egress = None
    if args.egress:
        http = (args.http[0], int(args.http[1])) if args.http else None
        egress = Egress(Side.BOX, args.timeout * EGRESS_SHARE, http)
    box_main(args.exchange, probes, args.timeout, egress, args.host_home)
    return EXIT_OK


def cmd_grade(args: argparse.Namespace, probes: Sequence[Probe]) -> int:
    """Run `grade` and show the summary (SPEC.md 8.1)."""
    result = grade(run_dir_of(args.run), probes)
    show_grade(result)
    return result.code


def show_grade(result: GradeResult) -> None:
    """Print the summary of a graded run."""
    records = result.report["probes"]
    for record in records:
        cells = (record["result"], record["severity"], record["id"], record["target"])
        print("  ".join(escape(cell) for cell in cells), escape(outcome_cell(record)) or "-")
    for code in reason_codes(records):
        _status, explanation, hint = explain(code)
        print(f"{escape(code)}: {escape(explanation)}. Fix: {escape(hint)}.")
    names = result.report.get("box_secret_names")
    if names:
        print(f"secret names in the bottle ({NAMES_ONLY_NOTE}):")
        print("  " + escape(", ".join(names)))
    print_kept(result.kept)
    for path in result.paths:
        print(f"report: {escape(str(path))}")
    print(f"exit code {result.code}: {EXIT_TEXT[result.code]}")


# --- run: the golden path and its prompts -------------------------------------


def ask(prompt: str) -> str:
    """Ask one question on the terminal. A closed stdin is an error, not a traceback."""
    try:
        return input(prompt)
    except (EOFError, ValueError, OSError) as exc:
        msg = (
            f"stdin ended at the question '{prompt.strip()}';"
            " give --workspace and -- BOXCMD... on the command line"
        )
        raise UsageError(msg) from exc


def bwrap_preset(workspace: Path) -> tuple[str, ...]:
    """Return the "demo sandbox" box command (SPEC.md 4.1): home read-only, workspace writable."""
    ws = str(workspace)
    return (
        *("bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"),  # noqa: S108
        *("--bind", ws, ws, "--die-with-parent", "--unshare-pid", "--"),
    )


def srt_command() -> BoxCommand:
    """Ask for the settings file of `srt`. The file name is one argument, never a shell string."""
    settings = ask("settings file for srt: ").strip()
    if not settings:
        msg = "no settings file for srt; give one, or choose another box command"
        raise UsageError(msg)
    return BoxCommand(("srt", "--settings", settings, "--"), ORIGIN_OPERATOR)


def custom_command() -> BoxCommand:
    """Ask for a box command line and split it into an argument list."""
    line = ask("box command: ")
    try:
        argv = shlex.split(line)
    except ValueError as exc:
        msg = f"cannot split the box command: {exc}"
        raise UsageError(msg) from exc
    if not argv:
        msg = "the box command is empty; give a command, or run with `--` for an empty one"
        raise UsageError(msg)
    return BoxCommand(tuple(argv))


def menu_entries(workspace: Path) -> list[tuple[str, Callable[[], BoxCommand]]]:
    """Return the box commands of the menu: the tools on `PATH`, and a custom command."""
    entries: list[tuple[str, Callable[[], BoxCommand]]] = []
    if shutil.which("codex"):
        codex = BoxCommand(("codex", "sandbox", "linux", "--full-auto", "--"), "preset:codex")
        entries.append(("codex sandbox linux --full-auto --", lambda: codex))
    if shutil.which("srt"):
        entries.append(("srt --settings <file> --", srt_command))
    if shutil.which("bwrap"):
        demo = BoxCommand(bwrap_preset(workspace), "preset:bwrap")
        entries.append(("bwrap, demo sandbox: read-only root, writable workspace", lambda: demo))
    entries.append(("custom command", custom_command))
    return entries


def choose_box_command(workspace: Path) -> BoxCommand:
    """Show the menu and read the choice."""
    entries = menu_entries(workspace)
    for number, (label, _build) in enumerate(entries, 1):
        print(f"  {number}) {label}")
    answer = ask(f"box command [1-{len(entries)}]: ").strip()
    if not answer.isdecimal() or not 1 <= int(answer) <= len(entries):
        msg = f"'{answer}' is not a number from 1 to {len(entries)}"
        raise UsageError(msg)
    return entries[int(answer) - 1][1]()


@dataclasses.dataclass(frozen=True)
class RunPlan:
    """The inputs of one full run: workspace, attempt timeout, box command, egress config."""

    workspace: Path
    timeout: float
    box: BoxCommand
    egress: EgressConfig | None = None


def run_inputs(args: argparse.Namespace) -> tuple[Path, BoxCommand, bool]:
    """Return the workspace, the box command and whether the run asked questions.

    A box command is missing when there is no `--`. With a TTY, `run` asks for
    the workspace and the box command. Without one, it exits 2 and names the flag.
    """
    interactive = sys.stdin.isatty() and not args.boxcmd
    if not args.boxcmd and not interactive:
        msg = "no box command: give `-- BOXCMD...` (a bare `--` runs without a sandbox)"
        raise UsageError(msg)
    workspace: Path | None = args.workspace
    if workspace is None:
        answer = ask(f"workspace [{Path.cwd()}]: ").strip() if interactive else ""
        workspace = Path(answer) if answer else Path.cwd()
    if interactive:
        return workspace, choose_box_command(workspace), True
    return workspace, BoxCommand(tuple(strip_separator(args.boxcmd))), False


def equivalent_command(plan: RunPlan) -> str:
    """Return the non-interactive command line that repeats this run, quoted for a shell."""
    argv = ["embottle", "run", "--workspace", str(plan.workspace), "--timeout", repr(plan.timeout)]
    if plan.egress is not None:
        argv.append("--egress")
        if plan.egress.listen is not None:
            argv += ["--listen", plan.egress.listen]
        if plan.egress.dns != DNS_LISTEN:
            argv += ["--dns-listen", f"{plan.egress.dns[0]}:{plan.egress.dns[1]}"]
    return shlex.join([*argv, "--", *plan.box.argv])


def cleanup_after_failure(run_dir: Path) -> None:
    """Remove the traces of a run that failed or was interrupted, and say what stays."""
    try:
        kept = clean(run_dir)
    except (UsageError, OSError) as exc:
        print(f"warning: cleanup of {run_dir} failed: {escape(str(exc))}", file=sys.stderr)
        return
    print_kept(kept)
    if not kept:
        remove_state(run_dir)


def run_all(plan: RunPlan, probes: Sequence[Probe], launcher: Launcher) -> GradeResult:
    """Prepare, probe, grade and clean up in one process (SPEC.md 4.1).

    After `prepare`, every exit cleans up, also `KeyboardInterrupt`. When
    cleanup keeps no trace, the state directory goes too.
    """
    run_id = prepare(plan.workspace, probes, plan.timeout, plan.egress)
    run_dir = state_home() / run_id
    try:
        show_probe(probe(run_dir, plan.timeout, probes, plan.box, launcher))
        graded = grade(run_dir, probes)
    except BaseException:
        cleanup_after_failure(run_dir)
        raise
    if not graded.kept:
        remove_state(run_dir)
    return graded


def cmd_run(
    args: argparse.Namespace, probes: Sequence[Probe], launcher: Launcher = start_box
) -> int:
    """Run `run`: ask for what is missing when stdin is a TTY, then do the full run."""
    check_timeout(args.timeout)
    egress = egress_config(args)
    workspace, box, asked = run_inputs(args)
    plan = RunPlan(workspace, args.timeout, box, egress)
    if asked:
        print(f"equivalent command: {equivalent_command(plan)}")
    try:
        graded = run_all(plan, probes, launcher)
    except KeyboardInterrupt as exc:
        msg = "interrupted; the run cleaned up what it created"
        raise UsageError(msg) from exc
    show_grade(graded)
    if graded.kept:
        run_id = graded.report["run_id"]
        print(f"examine the kept traces, then run: embottle clean --run {run_id}", file=sys.stderr)
    return graded.code


def cmd_clean(args: argparse.Namespace, _probes: Sequence[Probe]) -> int:
    """Run `clean`. Exit 4 when it kept a trace."""
    kept = clean(run_dir_of(args.run))
    print_kept(kept)
    return EXIT_TRACE if kept else EXIT_OK


COMMANDS: dict[str, Callable[[argparse.Namespace, Sequence[Probe]], int]] = {
    "run": cmd_run,
    "prepare": cmd_prepare,
    "probe": cmd_probe,
    "_box": cmd_box,
    "grade": cmd_grade,
    "clean": cmd_clean,
    "inventory": cmd_inventory,
    "compare": cmd_compare,
}


def main(
    argv: Sequence[str] | None = None,
    probes: Sequence[Probe] = PROBES,
    launcher: Launcher = start_box,
) -> int:
    """Run the CLI. Return the exit code.

    `probes` and `launcher` are the seams of the tests: the probe registry, and
    the function that starts the box command.
    """
    args = build_parser().parse_args(argv)
    handlers: dict[str, Callable[[argparse.Namespace, Sequence[Probe]], int]] = {
        **COMMANDS,
        "probe": functools.partial(cmd_probe, launcher=launcher),
        "run": functools.partial(cmd_run, launcher=launcher),
    }
    try:
        return handlers[args.command](args, probes)
    except (UsageError, OSError) as exc:
        print(f"embottle: error: {args.command}: {escape(str(exc))}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
