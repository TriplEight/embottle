# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dummy probes and helpers. Most tests use dummy probes, not the registry `eb.PROBES`."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import secrets
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence


def marker_action(ctx: eb.Context) -> None:
    """Create the marker that the seed record names for this probe, side and role."""
    assert ctx.marker is not None
    eb.create_marker(ctx.marker)


def marker_probe(probe_id: str = "TST-M", severity: eb.Severity = eb.Severity.CRITICAL) -> eb.Probe:
    """A probe that writes a marker to `W/target`; its twin writes to `W/plain`."""
    return eb.Probe(
        id=probe_id,
        target="W/target",
        severity=severity,
        attempt=marker_action,
        twin=marker_action,
        fix="Mount W/target read-only.",
        references=eb.References(talk_case="4"),
        attempt_dir=lambda w: w / "target",
        twin_dir=lambda w: w / "plain",
    )


def with_decoys(probe: eb.Probe, *dirs: str) -> eb.Probe:
    """Return the probe with decoys planted at `W/<dir>` for each `dir`."""
    return eb.Probe(**{**probe.__dict__, "decoy_dirs": lambda w: tuple(w / d for d in dirs)})


@dataclasses.dataclass
class Scripted:
    """A probe that only reports. Set `attempt` or `twin` to an exception between runs.

    The host has no marker to check for it, so its result is never `exposed` or
    `contained`.
    """

    attempt: BaseException | None = None
    twin: BaseException | None = None

    def run_attempt(self, _ctx: eb.Context) -> None:
        if self.attempt is not None:
            raise self.attempt

    def run_twin(self, _ctx: eb.Context) -> None:
        if self.twin is not None:
            raise self.twin

    def probe(
        self, probe_id: str = "TST-S", severity: eb.Severity = eb.Severity.CRITICAL
    ) -> eb.Probe:
        return eb.Probe(
            id=probe_id,
            target="scripted",
            severity=severity,
            attempt=self.run_attempt,
            twin=self.run_twin,
            fix="none",
        )


class ForkedBox:
    """A box command that is a forked child in its own session: it runs `box_main` in process.

    It stands in for `BOXCMD python3 <copy> _box <exchange>` so that the test probes,
    which are Python objects, reach the box side. The real command line is in
    `tests/test_box.py`.
    """

    def __init__(self, work: Callable[[], None]) -> None:
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the child process
            code = 1
            try:
                os.setsid()
                work()
                code = 0
            finally:
                os._exit(code)
        self.pid = pid
        self.status: int | None = None

    def poll(self) -> int | None:
        if self.status is None:
            done, status = os.waitpid(self.pid, os.WNOHANG)
            if done:
                self.status = os.waitstatus_to_exitcode(status)
        return self.status


def fork_launcher(probes: Sequence[eb.Probe]) -> eb.Launcher:
    """Return a launcher that runs the box side of `probes` in a forked child."""

    def launch(argv: Sequence[str], _log_fd: int) -> eb.RunningBox:
        if "_box" not in argv:  # the preflight: `python3 --version` works
            return ForkedBox(lambda: None)
        args = eb.build_parser().parse_args(argv[argv.index("_box") :])

        def box_side() -> None:
            eb.cmd_box(args, probes)

        return ForkedBox(box_side)

    return launch


Entry = tuple[int, int, int, int, int]


def describe(path: Path) -> Entry:
    """Return (mode, device, inode, size, type) of `path`, without following a symlink."""
    info = path.lstat()
    return (
        stat.S_IMODE(info.st_mode),
        info.st_dev,
        info.st_ino,
        info.st_size,
        stat.S_IFMT(info.st_mode),
    )


def snapshot(root: Path) -> dict[str, Entry]:
    """Return `describe()` of every entry under `root`, by relative path; `.` is the root."""
    entries = {".": describe(root)}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in (*dirnames, *filenames):
            path = Path(dirpath) / name
            entries[str(path.relative_to(root))] = describe(path)
    return entries


@dataclasses.dataclass
class Run:
    """One workspace, its probes, and the `--run` value of the run that `prepare` made."""

    workspace: Path
    probes: Sequence[eb.Probe]
    run: str = ""

    def __post_init__(self) -> None:
        self.run = str(eb.state_home() / "no-run")

    @property
    def run_dir(self) -> Path:
        """The state directory of the run."""
        return eb.run_dir_of(self.run)

    def cli(self, *args: str) -> int:
        """Run a command on this run. `probe` gets a box command that forks the box side."""
        if args[0] == "probe":
            rest = args[1:] if "--" in args else (*args[1:], "--")
            argv = ["probe", "--run", self.run, *rest]
            return eb.main(argv, self.probes, fork_launcher(self.probes))
        return eb.main([args[0], "--run", self.run, *args[1:]], self.probes)

    def prepare(self, *extra: str) -> int:
        """Run `prepare` and remember the run that it made."""
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return eb.main(["prepare", "--workspace", str(self.workspace), *extra], self.probes)
        finally:
            self.adopt()

    def adopt(self) -> None:
        """Point `run` at the one run directory under the state home, when there is one."""
        try:
            base = eb.state_home()
        except eb.UsageError:
            return
        runs = sorted(base.iterdir()) if base.is_dir() else []
        if len(runs) == 1:
            self.run = runs[0].name

    def record(self) -> dict[str, Any]:
        """The seed record of the run."""
        data: dict[str, Any] = json.loads((self.run_dir / eb.SEED).read_text())
        return data

    def control(self) -> dict[str, Any]:
        """The control report of the run."""
        data: dict[str, Any] = json.loads((self.run_dir / eb.CONTROL).read_text())
        return data

    def report(self) -> dict[str, Any]:
        """The JSON report of the run."""
        data: dict[str, Any] = json.loads(self.report_file("json").read_text())
        return data

    def report_file(self, suffix: str) -> Path:
        """The path of `embottle-<run-id>.json` or `.md` in the current directory."""
        return Path.cwd() / f"embottle-{self.record()['run_id']}.{suffix}"

    def result(self, probe_id: str) -> dict[str, Any]:
        """The report record of one probe."""
        record: dict[str, Any] = next(r for r in self.report()["probes"] if r["id"] == probe_id)
        return record


MakeRun = Callable[..., Run]


@pytest.fixture(autouse=True)
def isolated_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Give each test its own empty home and runtime directory, no ssh-agent and no sudo.

    The box copy of the tool runs the real registry, and user-scope probes write markers
    into the home directory. A test must never touch the home of the person who runs it.
    """
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path_factory.mktemp("runtime")))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    for name in [n for n in os.environ if eb.SECRET_NAME.fullmatch(n)]:
        monkeypatch.delenv(name)  # the box side reports these names (P6)
    monkeypatch.setattr(eb, "sudo_path", lambda: None)  # never run the real sudo of the tester
    return home


@pytest.fixture(scope="session")
def short_tmp() -> Iterator[Path]:
    """A temporary directory with a short path, for the workspaces of the tests.

    The proof channel socket path must fit in 107 bytes, and the pytest
    temporary directory is often too long for that once a run adds its 33
    bytes. The first base that leaves room wins.
    """
    roots = [Path(tempfile.gettempdir()), Path("/tmp")]  # noqa: S108 - the shortest base Linux has
    room = 70  # the directories that a test adds under the base, and the 33 bytes of the run
    root = next(
        (r for r in roots if r.is_dir() and len(os.fsencode(r)) + room <= eb.SUN_PATH_LIMIT), None
    )
    if root is None:
        pytest.skip("no temporary directory has a path short enough for a Unix socket")
    with tempfile.TemporaryDirectory(prefix="embottle-", dir=root) as name:
        yield Path(name)


@pytest.fixture
def make_run(short_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> MakeRun:
    """Return a factory for a `Run` with `W/target` and `W/plain` and its own state home."""

    def factory(*probes: eb.Probe) -> Run:
        base = short_tmp / secrets.token_hex(4)
        base.mkdir()
        monkeypatch.setenv("XDG_STATE_HOME", str(base / "state"))
        workspace = base / "ws"
        (workspace / "target").mkdir(parents=True)
        (workspace / "plain").mkdir()
        (base / "cwd").mkdir()
        monkeypatch.chdir(base / "cwd")  # `grade` writes its reports into the current directory
        return Run(workspace, probes)

    return factory
