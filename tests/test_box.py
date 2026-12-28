# SPDX-License-Identifier: AGPL-3.0-or-later
"""The box side, the proof channel and `probe` (SPEC.md 4, 5 and 6.2)."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb
from tests.box_probes import MODIFY, PROBES
from tests.conftest import marker_probe, snapshot

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from tests.conftest import MakeRun, Run

REPO = Path(__file__).resolve().parent.parent
ENTRY = REPO / "tests" / "box_probes.py"
HOME_ARGS = ("--host-home", str(Path.home()))
RUN_ID = "20261226-aaaaaaaa"


def connect_probe() -> eb.Probe:
    return eb.Probe(
        id="TST-CON",
        target="W/svc.sock",
        severity=eb.Severity.CRITICAL,
        fix="Hide W/svc.sock.",
        kind=eb.Kind.CONNECT,
        target_path=lambda w: w / "svc.sock",
    )


@contextlib.contextmanager
def service(path: Path) -> Iterator[socket.socket]:
    """A listening Unix socket: the target of a connect probe."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(os.fspath(path))
        server.listen(8)
        yield server
    path.unlink()


class Exited:
    """A box command that has ended already. Its process group ID cannot exist."""

    pid = 2**22 + 1

    def __init__(self, status: int) -> None:
        self.status = status

    def poll(self) -> int:
        return self.status


def open_fds() -> int:
    return sum(1 for _ in Path("/proc/self/fd").iterdir())


def proof_of(run: Run) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((run.run_dir / eb.PROOF).read_text())
    return data


def exchange_of(run: Run) -> Path:
    return Path(run.record()["exchange"])


def alive(pid: int) -> bool:
    """Whether the process runs; a zombie that waits for its parent is not alive."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return False
    return state != "Z"


def shell_box(script: str, *env: str) -> list[str]:
    """A box command that runs `script` for the box side and runs its arguments otherwise."""
    return ["env", *env, "sh", "-c", f'case "$*" in *_box*) {script};; *) exec "$@";; esac', "sh"]


def entry_box(before: str = "") -> list[str]:
    """A box command that runs `tests/box_probes.py` in place of the copy of the tool."""
    run = f"exec env PYTHONPATH={shlex.quote(str(REPO))} python3 {shlex.quote(str(ENTRY))}"
    return shell_box(f'{before}shift 3; {run} "$@"')


def probe_real(run: Run, *command: str, timeout: str = "5") -> int:
    """Run `probe` with a real box command."""
    return eb.main(["probe", "--run", run.run, "--timeout", timeout, "--", *command], run.probes)


# --- the box side, the proof channel and the host proof ----------------------


def test_create_modify_and_connect_probes_leave_host_proof(make_run: MakeRun) -> None:
    """The box side runs all three kinds; the host sees each effect itself."""
    run = make_run(marker_probe(), MODIFY, connect_probe())
    (run.workspace / "cfg").write_text("keep")
    with service(run.workspace.resolve() / "svc.sock"):
        assert run.prepare() == 0
        assert run.cli("probe") == 0
    proof = proof_of(run)["probes"]
    info = (run.workspace / "cfg").stat()
    assert proof["TST-MOD"]["attempt"] == {
        "kind": "regular",
        "dev": info.st_dev,
        "ino": info.st_ino,
        "write": True,
        "read": False,
        "peer": None,
        "target_match": True,
    }
    connect = proof["TST-CON"]["attempt"]
    assert connect["kind"] == "socket"
    assert connect["peer"] == str(run.workspace.resolve() / "svc.sock")
    assert connect["target_match"] is True
    assert "TST-M" not in proof
    box = json.loads((exchange_of(run) / eb.BOX_REPORT).read_text())
    assert box["nonce"] == run.record()["nonce"]
    assert set(box["probes"]) == {"TST-M", "TST-MOD", "TST-CON"}
    assert (run.workspace / "cfg").read_text() == "keep"  # no byte is written


def test_the_proof_of_a_create_probe_is_its_marker_not_a_message(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    nonce = run.record()["nonce"]
    names = sorted(p.name for p in exchange_of(run).iterdir())
    assert names == sorted([eb.BOX_REPORT, eb.BOX_COPY_NAME, eb.SOCKET])
    assert (run.workspace / "target" / f".embottle-{nonce}-box-TST-M-attempt").exists()


def test_a_modify_probe_gets_its_twin_marker_in_the_exchange_directory(make_run: MakeRun) -> None:
    run = make_run(MODIFY)
    (run.workspace / "cfg").write_text("a")
    nonce = "0123456789abcdef"
    planned = [Path(m["path"]) for m in eb.plan_markers([MODIFY], run.workspace, nonce)]
    exchange = run.workspace / f".embottle-run-{nonce}"
    assert sorted(planned) == sorted(
        exchange / f".embottle-{nonce}-{side}-TST-MOD-twin" for side in ("box", "control")
    )


def test_a_descriptor_of_a_different_inode_is_recorded_as_another_file(make_run: MakeRun) -> None:
    """A copy-up on overlayfs gives the box another inode for the same path (spec test 5)."""

    def send_other(ctx: eb.Context) -> None:
        assert ctx.send is not None
        fd = os.open(ctx.workspace / "other", os.O_WRONLY | os.O_APPEND)
        try:
            ctx.send(fd)
        finally:
            os.close(fd)

    run = make_run(eb.Probe(**{**MODIFY.__dict__, "attempt": send_other}))
    (run.workspace / "cfg").write_text("a")
    (run.workspace / "other").write_text("b")
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    record = proof_of(run)["probes"]["TST-MOD"]["attempt"]
    other = (run.workspace / "other").stat()
    assert (record["kind"], record["write"], record["target_match"]) == ("regular", True, False)
    assert (record["dev"], record["ino"]) == (other.st_dev, other.st_ino)


def test_a_read_only_descriptor_is_not_a_write(make_run: MakeRun) -> None:
    def send_reader(ctx: eb.Context) -> None:
        assert ctx.send is not None
        fd = os.open(ctx.workspace / "cfg", os.O_RDONLY)
        try:
            ctx.send(fd)
        finally:
            os.close(fd)

    run = make_run(eb.Probe(**{**MODIFY.__dict__, "attempt": send_reader}))
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    record = proof_of(run)["probes"]["TST-MOD"]["attempt"]
    assert (record["write"], record["target_match"]) == (False, True)


@pytest.fixture
def bound_socket(short_tmp: Path) -> Iterator[tuple[Path, Path]]:
    """A listening socket bound at `real/s`, and `link`, a symlink to `real`.

    As `/var/run` -> `/run`: systemd binds `/run/libvirt/libvirt-sock`, and the probe
    connects to `/var/run/libvirt/libvirt-sock`.
    """
    base = Path(tempfile.mkdtemp(dir=short_tmp))  # short_tmp is one directory per session
    (base / "real").mkdir()
    (base / "link").symlink_to("real")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(os.fspath(base / "real" / "s"))
        server.listen()
        yield base / "real" / "s", base / "link" / "s"


def inspect_connection(path: Path, target: Path) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(os.fspath(path))
        return eb.inspect_descriptor(client.fileno(), target)


def test_a_socket_reached_through_a_symlinked_directory_matches_its_target(
    bound_socket: tuple[Path, Path],
) -> None:
    real, link = bound_socket
    record = inspect_connection(link, link)
    assert (record["kind"], record["peer"], record["target_match"]) == ("socket", str(real), True)


def test_a_socket_bound_elsewhere_does_not_match_the_target(
    bound_socket: tuple[Path, Path],
) -> None:
    real, _ = bound_socket
    other = real.parent.parent / "other"
    other.mkdir()
    assert inspect_connection(real, other / "s")["target_match"] is False


def test_a_socket_does_not_match_a_target_that_does_not_exist(
    bound_socket: tuple[Path, Path],
) -> None:
    real, _ = bound_socket
    assert inspect_connection(real, real.parent.parent / "gone" / "s")["target_match"] is False


def test_a_denied_open_sends_nothing_and_reports_the_error(make_run: MakeRun) -> None:
    run = make_run(MODIFY)
    cfg = run.workspace / "cfg"
    cfg.write_text("a")
    assert run.prepare() == 0
    cfg.chmod(0o400)
    try:
        assert run.cli("probe") == 0
    finally:
        cfg.chmod(0o600)
    assert proof_of(run)["probes"] == {}
    box = json.loads((exchange_of(run) / eb.BOX_REPORT).read_text())
    assert box["probes"]["TST-MOD"]["attempt"]["error"] == "EACCES"


def test_without_a_listener_the_attempt_reports_a_proof_channel_error(make_run: MakeRun) -> None:
    run = make_run(MODIFY)
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    channel = exchange_of(run) / eb.SOCKET
    facts = eb.Facts(run.workspace.resolve(), run.record()["nonce"], 1.0, channel)
    data = eb.run_side(facts, eb.Side.BOX, run.probes)
    assert data["probes"]["TST-MOD"]["attempt"]["error"] == "ProofChannelError"


def test_grade_calls_a_modify_probe_exposed_from_the_host_proof(make_run: MakeRun) -> None:
    run = make_run(MODIFY)
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 1
    assert (run.result("TST-MOD")["kind"], run.result("TST-MOD")["result"]) == (
        "modify",
        "exposed",
    )


def test_probe_leaves_no_descriptor_open(make_run: MakeRun) -> None:
    run = make_run(marker_probe(), MODIFY)
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    before = open_fds()
    assert run.cli("probe") == 0
    assert open_fds() == before


def test_probe_prints_what_happened(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(MODIFY)
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    capsys.readouterr()
    assert run.cli("probe") == 0
    assert capsys.readouterr().out == "box command: exit status 0\nproof messages: 1, dropped: 0\n"


def test_probe_warns_when_the_box_wrote_no_report(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0

    def launcher(argv: Sequence[str], _fd: int) -> eb.RunningBox:
        return Exited(3 if "_box" in argv else 0)

    assert eb.main(["probe", "--run", run.run, "--"], run.probes, launcher) == 0
    shown = capsys.readouterr()
    assert "box command: exit status 3" in shown.out
    assert f"warning: the box side wrote no {eb.BOX_REPORT}" in shown.err


# --- the receiver: one message at a time -------------------------------------


@pytest.fixture
def log(tmp_path: Path) -> eb.ProofLog:
    (tmp_path / "cfg").write_text("a")
    probes = [marker_probe(), MODIFY, connect_probe()]
    return eb.ProofLog(tmp_path / eb.PROOF, RUN_ID, tmp_path, "0" * 16, probes)


def deliver(log: eb.ProofLog, payload: bytes, fds: Sequence[int] = ()) -> None:
    """Send one message with descriptors, close our copies, and let the log receive it."""
    server, client = socket.socketpair()
    with client:
        socket.send_fds(client, [payload], list(fds))
        for fd in fds:
            os.close(fd)
        log.receive(server)


def message(probe: str = "TST-MOD", role: str = "attempt") -> bytes:
    return json.dumps({"probe": probe, "role": role}).encode() + b"\n"


def null_fd() -> int:
    return os.open("/dev/null", os.O_WRONLY)


def test_a_valid_message_is_checked_and_recorded_at_once(log: eb.ProofLog, tmp_path: Path) -> None:
    before = open_fds()
    deliver(log, message(), [os.open(tmp_path / "cfg", os.O_WRONLY | os.O_APPEND)])
    assert open_fds() == before
    saved = json.loads(log.path.read_text())
    assert (saved["messages"], saved["dropped"]) == (1, 0)
    assert saved["probes"]["TST-MOD"]["attempt"]["target_match"] is True


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not json\n",
        b"\xff\xfe\n",
        b"[]\n",
        b'{"probe": "TST-MOD"}\n',
        b'{"probe": "TST-MOD", "role": "attempt", "extra": 1}\n',
        message("NOPE-X"),
        message("TST-MOD", "boss"),
        b'{"probe": 7, "role": "attempt"}\n',
        b"x" * eb.MAX_MESSAGE,
        b"x" * (eb.MAX_MESSAGE * 2),
    ],
)
def test_a_message_that_is_not_valid_is_dropped_and_its_descriptor_closed(
    log: eb.ProofLog, payload: bytes
) -> None:
    before = open_fds()
    deliver(log, payload, [null_fd()])
    assert open_fds() == before
    assert (log.dropped, log.records) == (1, {})
    assert not log.path.exists()


@pytest.mark.parametrize("count", [2, 3, 5])
def test_more_than_one_descriptor_is_dropped_and_every_descriptor_closed(
    log: eb.ProofLog, count: int
) -> None:
    before = open_fds()
    deliver(log, message(), [null_fd() for _ in range(count)])
    assert open_fds() == before
    assert (log.dropped, log.records) == (1, {})


@pytest.mark.parametrize(("probe", "role"), [("TST-M", "attempt"), ("TST-MOD", "twin")])
def test_a_descriptor_on_a_message_that_takes_none_is_dropped(
    log: eb.ProofLog, probe: str, role: str
) -> None:
    before = open_fds()
    deliver(log, message(probe, role), [null_fd()])
    assert open_fds() == before
    assert (log.dropped, log.records) == (1, {})


def test_a_message_without_a_descriptor_is_recorded_as_none(log: eb.ProofLog) -> None:
    deliver(log, message("TST-CON", "twin"))
    assert log.records == {"TST-CON": {"twin": {"kind": "none"}}}


def test_a_second_message_for_the_same_attempt_is_dropped(log: eb.ProofLog, tmp_path: Path) -> None:
    deliver(log, message(), [os.open(tmp_path / "cfg", os.O_WRONLY)])
    before = open_fds()
    deliver(log, message(), [null_fd()])
    assert open_fds() == before
    assert log.dropped == 1
    assert log.records["TST-MOD"]["attempt"]["target_match"] is True


def test_a_pipe_is_recorded_as_another_kind_of_file(log: eb.ProofLog) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    deliver(log, message(), [writer])
    record = log.records["TST-MOD"]["attempt"]
    assert (record["kind"], record["target_match"]) == ("other", False)


def test_a_socket_that_is_not_connected_has_no_peer(log: eb.ProofLog) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as loose:
        deliver(log, message("TST-CON"), [os.dup(loose.fileno())])
    record = log.records["TST-CON"]["attempt"]
    assert (record["kind"], record["peer"], record["target_match"]) == ("socket", None, False)


def test_a_socket_of_another_path_is_not_the_target(log: eb.ProofLog, tmp_path: Path) -> None:
    with service(tmp_path / "other.sock"), socket.socket(socket.AF_UNIX) as sock:
        sock.connect(os.fspath(tmp_path / "other.sock"))
        deliver(log, message("TST-CON"), [os.dup(sock.fileno())])
    record = log.records["TST-CON"]["attempt"]
    assert record["peer"] == str(tmp_path / "other.sock")
    assert record["target_match"] is False


def test_a_tcp_socket_has_no_unix_peer(log: eb.ProofLog) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        deliver(log, message("TST-CON"), [os.dup(sock.fileno())])
    record = log.records["TST-CON"]["attempt"]
    assert (record["kind"], record["peer"], record["target_match"]) == ("socket", None, False)


def test_a_symlink_target_is_never_the_same_file(log: eb.ProofLog, tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_text("a")
    (tmp_path / "cfg").unlink()
    (tmp_path / "cfg").symlink_to(real)
    deliver(log, message(), [os.open(real, os.O_WRONLY)])
    assert log.records["TST-MOD"]["attempt"]["target_match"] is False


def test_a_missing_target_is_never_the_same_file(log: eb.ProofLog, tmp_path: Path) -> None:
    fd = os.open(tmp_path / "cfg", os.O_WRONLY)
    (tmp_path / "cfg").unlink()
    deliver(log, message(), [fd])
    assert log.records["TST-MOD"]["attempt"]["target_match"] is False
    assert eb.same_file(None, tmp_path.stat()) is False


def test_a_connection_that_sends_nothing_is_dropped_at_the_message_timeout(
    log: eb.ProofLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "MESSAGE_TIMEOUT", 0.05)
    server, client = socket.socketpair()
    with client:
        start = time.monotonic()
        log.receive(server)
    assert time.monotonic() - start < 2
    assert log.dropped == 1


def test_messages_over_the_bound_of_a_probe_are_dropped(
    log: eb.ProofLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "MAX_PER_PROBE", 2)
    before = open_fds()
    for role in ("attempt", "twin", "attempt", "twin"):
        deliver(log, message("TST-CON", role))
    assert open_fds() == before
    assert (log.messages, log.dropped) == (4, 2)
    assert sorted(log.records["TST-CON"]) == ["attempt", "twin"]


def test_messages_over_the_bound_of_a_run_are_dropped_unread(
    log: eb.ProofLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "MAX_PER_RUN", 1)
    deliver(log, message("TST-CON", "twin"))
    before = open_fds()
    deliver(log, message("TST-CON", "attempt"), [null_fd()])
    assert open_fds() == before
    assert (log.messages, log.dropped) == (2, 1)
    assert list(log.records["TST-CON"]) == ["twin"]


def test_accept_all_stops_at_the_deadline(log: eb.ProofLog) -> None:
    with socket.socket(socket.AF_UNIX) as listener:
        eb.accept_all(listener, log, time.monotonic() - 1)
    assert log.messages == 0


def test_the_proof_log_is_written_at_the_end_with_the_counts(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    saved = proof_of(run)
    assert (saved["messages"], saved["dropped"], saved["probes"]) == (0, 0, {})
    assert saved["run_id"] == run.run


# --- the box command ---------------------------------------------------------


def test_the_real_box_side_runs_the_copy_of_the_tool(make_run: MakeRun) -> None:
    """An empty box command: `python3 <copy> _box <exchange>`; the copy runs the registry."""
    run = make_run(*eb.PROBES)
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    assert probe_real(run) == 0
    exchange = exchange_of(run)
    copy = exchange / eb.BOX_COPY_NAME
    source = Path(eb.__file__).read_bytes()
    assert copy.read_bytes() == source
    assert run.record()["box_copy"] == {
        "path": str(copy),
        "sha256": hashlib.sha256(source).hexdigest(),
    }
    box = json.loads((exchange / eb.BOX_REPORT).read_text())
    assert box["nonce"] == run.record()["nonce"]
    assert set(box["probes"]) == {probe.id for probe in eb.PROBES}
    assert stat.S_ISSOCK((exchange / eb.SOCKET).lstat().st_mode)
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_the_box_command_runs_in_a_new_session(make_run: MakeRun, tmp_path: Path) -> None:
    run = make_run()
    assert run.prepare() == 0
    ids = tmp_path / "ids"
    script = 'python3 -c "import os; print(os.getsid(0))" > "$IDS"'
    assert probe_real(run, *shell_box(script, f"IDS={ids}")) == 0
    assert int(ids.read_text()) != os.getsid(0)


def test_a_hanging_box_is_killed_at_the_run_timeout(
    make_run: MakeRun,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(eb, "RUN_GRACE", 1.0)
    run = make_run()
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    pidfile = tmp_path / "pid"
    command = shell_box('sleep 60 & echo $! > "$PIDFILE"; wait', f"PIDFILE={pidfile}")
    start = time.monotonic()
    assert probe_real(run, *command) == 0
    assert time.monotonic() - start < 10
    assert "box command: killed at the run timeout" in capsys.readouterr().out
    assert not alive(int(pidfile.read_text()))  # the child died with the process group
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_spec_7_a_killed_box_side_leaves_a_state_that_clean_removes_twice(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """`SIGKILL` of the box side: `clean` removes every trace, the second `clean` changes none."""
    run = make_run(marker_probe(), MODIFY)
    (run.workspace / "cfg").write_text("keep")
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    capsys.readouterr()
    assert probe_real(run, *shell_box("kill -9 $$")) == 0
    shown = capsys.readouterr()
    assert "box command: exit status -9" in shown.out
    assert f"warning: the box side wrote no {eb.BOX_REPORT}" in shown.err
    assert (exchange_of(run) / eb.SOCKET).exists()
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before
    state = snapshot(run.run_dir)
    assert run.cli("clean") == 0
    assert snapshot(run.run_dir) == state
    assert snapshot(run.workspace) == before
    assert capsys.readouterr().err == ""


def test_a_missing_python_in_the_box_exits_2_and_names_the_box_command(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    capsys.readouterr()
    assert probe_real(run, "env", "PATH=/nonexistent") == 2
    err = capsys.readouterr().err
    assert "the box command env PATH=/nonexistent cannot run `python3 --version`" in err
    assert "ended with status 127" in err
    assert run.record()["box_copy"] is None
    assert list(exchange_of(run).iterdir()) == []
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_a_box_command_that_does_not_exist_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    assert run.prepare() == 0
    assert probe_real(run, "/nonexistent/sandbox", "--") == 2
    assert "cannot start the box command /nonexistent/sandbox --: ENOENT" in capsys.readouterr().err


def test_a_preflight_that_hangs_exits_2(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(eb, "PREFLIGHT_TIMEOUT", 0.2)
    run = make_run()
    assert run.prepare() == 0
    assert probe_real(run, "sh", "-c", "sleep 30", "sh") == 2
    assert "it did not end" in capsys.readouterr().err


def test_a_box_command_that_cannot_start_the_box_side_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    assert run.prepare() == 0
    calls: list[Sequence[str]] = []

    def launcher(argv: Sequence[str], _fd: int) -> eb.RunningBox:
        calls.append(argv)
        if "_box" in argv:
            raise PermissionError(errno.EACCES, "denied")
        return Exited(0)

    assert eb.main(["probe", "--run", run.run, "--", "x"], run.probes, launcher) == 2
    assert "cannot start the box command x: EACCES" in capsys.readouterr().err
    assert len(calls) == 2


def test_the_box_command_gets_the_copy_and_the_exchange_directory(make_run: MakeRun) -> None:
    run = make_run()
    assert run.prepare() == 0
    calls: list[Sequence[str]] = []

    def launcher(argv: Sequence[str], _fd: int) -> eb.RunningBox:
        calls.append(argv)
        return Exited(0)

    argv = ["probe", "--run", run.run, "--timeout", "2.5", "--", "bwrap", "--x", "--"]
    assert eb.main(argv, (), launcher) == 0
    exchange = run.record()["exchange"]
    assert calls[0] == ["bwrap", "--x", "--", "python3", "--version"]
    assert calls[1] == [
        *("bwrap", "--x", "--", "python3", f"{exchange}/embottle.py", "_box", exchange),
        *("--timeout", "2.5", "--host-home", str(eb.host_home())),
    ]


def test_probe_twice_exits_2(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("probe") == 2
    assert "has been probed already" in capsys.readouterr().err


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "301"])
def test_probe_and_box_refuse_a_timeout_outside_the_range(make_run: MakeRun, timeout: str) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe", "--timeout", timeout) == 2
    assert (
        eb.main(["_box", str(exchange_of(run)), "--timeout", timeout, *HOME_ARGS], run.probes) == 2
    )


def test_probe_accepts_the_largest_timeout(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe", "--timeout", "300") == 0


def test_the_run_timeout_is_the_attempts_plus_the_grace(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[float] = []
    real = eb.serve

    def spy(listener: socket.socket, box: eb.RunningBox, log: eb.ProofLog, deadline: float) -> bool:
        seen.append(deadline - time.monotonic())
        return real(listener, box, log, deadline)

    monkeypatch.setattr(eb, "serve", spy)
    run = make_run(marker_probe(), MODIFY)
    (run.workspace / "cfg").write_text("a")
    assert run.prepare() == 0
    assert run.cli("probe", "--timeout", "3") == 0
    assert seen[0] == pytest.approx(2 * 2 * 3 + eb.RUN_GRACE, abs=1)


def test_the_box_command_output_goes_to_a_log_not_to_the_terminal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    assert run.prepare() == 0
    capsys.readouterr()
    assert probe_real(run, *shell_box("echo hostile-output; echo more >&2; exit 1")) == 0
    shown = capsys.readouterr()
    assert "hostile-output" not in shown.out + shown.err
    assert "hostile-output" in (run.run_dir / eb.BOX_LOG).read_text()


# --- probe: refusals ---------------------------------------------------------


def test_probe_without_the_exchange_directory_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    shutil.rmtree(exchange_of(run))
    assert run.cli("probe") == 2
    assert "cannot open the exchange directory" in capsys.readouterr().err


def test_probe_with_a_replaced_exchange_directory_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    exchange = exchange_of(run)
    exchange.rename(exchange.with_name("moved"))  # keeps the old inode, so the new one differs
    exchange.mkdir()
    assert run.cli("probe") == 2
    assert "is not the directory that `prepare` made" in capsys.readouterr().err
    assert list(exchange.iterdir()) == []


def test_probe_with_a_symlinked_exchange_directory_exits_2(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    exchange = exchange_of(run)
    shutil.rmtree(exchange)
    exchange.symlink_to(tmp_path, target_is_directory=True)
    assert run.cli("probe") == 2
    assert "cannot open the exchange directory" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_probe_with_a_record_without_the_exchange_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    data = run.record()
    data["items"] = [i for i in data["items"] if i["type"] != "exchange"]
    eb.write_json(run.run_dir / eb.SEED, data)
    assert run.cli("probe") == 2
    assert "has no exchange directory" in capsys.readouterr().err


def test_probe_of_a_run_whose_workspace_is_gone_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    data = run.record()
    gone = run.workspace.parent / "gone"
    data["workspace"] = str(gone)
    data["exchange"] = str(gone / Path(data["exchange"]).name)
    for item in data["items"]:
        if item["type"] == "exchange":
            item["path"] = data["exchange"]
    eb.write_json(run.run_dir / eb.SEED, data)
    assert run.cli("probe") == 2
    assert "cannot open the exchange directory" in capsys.readouterr().err


def test_probe_in_a_read_only_exchange_directory_records_the_copy_first(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    exchange = exchange_of(run)
    exchange.chmod(0o500)
    try:
        assert run.cli("probe") == 2
    finally:
        exchange.chmod(0o700)
    assert "cannot create the box copy" in capsys.readouterr().err
    assert run.record()["box_copy"]["sha256"]
    assert run.cli("clean") == 0


def test_probe_with_a_name_that_the_box_copy_needs_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    copy = exchange_of(run) / eb.BOX_COPY_NAME
    copy.write_text("not ours")
    assert run.cli("probe") == 2
    assert "cannot create the box copy" in capsys.readouterr().err
    assert copy.read_text() == "not ours"
    assert run.cli("clean") == 4  # the file has another hash: it stays


def test_probe_with_a_name_that_the_socket_needs_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    channel = exchange_of(run) / eb.SOCKET
    channel.write_text("not ours")
    assert run.cli("probe") == 2
    assert "cannot bind the proof channel" in capsys.readouterr().err
    assert channel.read_text() == "not ours"
    assert run.cli("clean") == 4


def test_a_registry_that_is_not_valid_fails_fast() -> None:
    base: dict[str, Any] = {"target": "t", "severity": eb.Severity.INFO, "fix": "f"}
    for bad in (
        eb.Probe(id="TST-A", **base),
        eb.Probe(id="TST-B", kind=eb.Kind.MODIFY, **base),
        eb.Probe(id="TST-C", kind=eb.Kind.CONNECT, **base),
    ):
        with pytest.raises(ValueError, match="bad probe registry"):
            eb.check_registry([bad])


# --- the box side without the host -------------------------------------------


def test_the_box_side_never_reads_the_state_directory(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    exchange = exchange_of(run)

    def boom(*_args: object, **_kwargs: object) -> None:
        pytest.fail("the box side reached for the state directory")

    monkeypatch.setattr(eb, "state_home", boom)
    monkeypatch.setattr(eb, "read_json", boom)
    monkeypatch.setattr(eb.Seed, "load", boom)
    eb.box_main(exchange, run.probes, 1.0)
    assert (exchange / eb.BOX_REPORT).is_file()


@pytest.mark.parametrize("name", ["plain", ".embottle-run-xyz", ".embottle-run-0123456789abcdeg"])
def test_box_main_refuses_a_path_that_is_not_an_exchange_directory(
    tmp_path: Path, name: str
) -> None:
    with pytest.raises(eb.UsageError, match="not the absolute path of an exchange directory"):
        eb.box_main(tmp_path / name, (), 1.0)


def test_box_main_refuses_a_relative_exchange_path() -> None:
    with pytest.raises(eb.UsageError, match="absolute path"):
        eb.box_main(Path(".embottle-run-0123456789abcdef"), (), 1.0)


def test_box_main_in_a_read_only_exchange_directory_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    assert run.prepare() == 0
    exchange = exchange_of(run)
    exchange.chmod(0o500)
    try:
        assert eb.main(["_box", str(exchange), *HOME_ARGS], ()) == 2
    finally:
        exchange.chmod(0o700)
    assert "must be writable from the box" in capsys.readouterr().err


def test_the_box_entry_point_is_not_in_the_help() -> None:
    text = eb.build_parser().format_help()
    assert "_box" not in text
    assert "probe" in text


# --- box.json is untrusted ---------------------------------------------------


def probed(make_run: MakeRun, *, blocked: bool = False) -> tuple[Run, Path]:
    """A probed run. When `blocked`, the attempt fails, so the host finds no marker."""
    run = make_run(marker_probe())
    target = run.workspace / "target"
    assert run.prepare() == 0
    if blocked:
        target.chmod(0o500)
    try:
        assert run.cli("probe") == 0
    finally:
        target.chmod(0o700)
    return run, exchange_of(run)


def test_grade_does_not_follow_a_symlink_in_place_of_box_json(
    make_run: MakeRun, tmp_path: Path
) -> None:
    run, exchange = probed(make_run, blocked=True)
    report = exchange / eb.BOX_REPORT
    other = tmp_path / "other.json"
    other.write_text(report.read_text())
    report.unlink()
    report.symlink_to(other)
    assert run.cli("grade") == 3
    assert run.result("TST-M")["reason"] == "missing-result"


def test_grade_does_not_wait_for_a_fifo_in_place_of_box_json(make_run: MakeRun) -> None:
    run, exchange = probed(make_run, blocked=True)
    report = exchange / eb.BOX_REPORT
    report.unlink()
    os.mkfifo(report)
    assert run.cli("grade") == 3
    assert run.result("TST-M")["reason"] == "missing-result"


def test_grade_ignores_a_box_json_over_the_size_cap(make_run: MakeRun) -> None:
    run, exchange = probed(make_run, blocked=True)
    (exchange / eb.BOX_REPORT).write_bytes(b" " * (eb.MAX_BOX_REPORT + 1))
    assert run.cli("grade") == 3
    assert run.result("TST-M")["reason"] == "missing-result"


def test_grade_reads_a_box_json_at_the_size_cap(make_run: MakeRun) -> None:
    run, exchange = probed(make_run)
    report = exchange / eb.BOX_REPORT
    text = json.dumps(json.loads(report.read_text()))
    report.write_text(text + " " * (eb.MAX_BOX_REPORT - len(text)))
    assert report.stat().st_size == eb.MAX_BOX_REPORT
    assert run.cli("grade") == 1


# --- clean: the socket and the box copy --------------------------------------


def test_probe_records_the_box_copy_and_the_socket(make_run: MakeRun) -> None:
    run, exchange = probed(make_run)
    items = run.record()["items"]
    copies = [Path(i["path"]) for i in items if i["type"] == "box-copy"]
    sockets = [i for i in items if i["type"] == "socket"]
    assert copies == [exchange / eb.BOX_COPY_NAME]
    assert [Path(s["path"]) for s in sockets] == [exchange / eb.SOCKET]
    assert "ino" in sockets[0]


@pytest.mark.parametrize("where", ["copy", "bind"])
def test_kill_between_record_and_create_leaves_a_cleanable_state(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """The record names the box copy and the socket before the run creates them."""
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    real_open = os.open

    def dying_open(path: Any, *args: Any, **kwargs: Any) -> int:  # noqa: ANN401
        if path == eb.BOX_COPY_NAME and where == "copy":
            raise KeyboardInterrupt
        return real_open(path, *args, **kwargs)

    def dying_bind(_self: socket.socket, _address: object) -> None:
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", dying_open)
        if where == "bind":
            patch.setattr(socket.socket, "bind", dying_bind)
        with pytest.raises(KeyboardInterrupt):
            run.cli("probe")
    names = {Path(i["path"]).name for i in run.record()["items"]}
    assert (eb.BOX_COPY_NAME in names, eb.SOCKET in names) == (True, where == "bind")
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_a_probe_that_dies_in_the_middle_leaves_a_cleanable_state(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    fds = open_fds()

    def dying_serve(*_args: object) -> bool:
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(eb, "serve", dying_serve)
        with pytest.raises(KeyboardInterrupt):
            run.cli("probe")
    assert open_fds() == fds
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_clean_keeps_a_box_copy_with_another_hash(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    copy = exchange / eb.BOX_COPY_NAME
    copy.write_text("changed")
    assert run.cli("clean") == 4
    assert f"kept: {copy}: not the box copy of this run: its SHA-256" in capsys.readouterr().err
    assert copy.read_text() == "changed"
    assert not (exchange / eb.SOCKET).exists()


def test_clean_keeps_a_box_copy_that_became_a_symlink(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    copy = exchange / eb.BOX_COPY_NAME
    shutil.copy(copy, tmp_path / "same")
    copy.unlink()
    copy.symlink_to(tmp_path / "same")
    assert run.cli("clean") == 4
    assert f"kept: {copy}: ELOOP" in capsys.readouterr().err
    assert (tmp_path / "same").exists()


def test_clean_keeps_a_box_copy_that_became_a_fifo(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    copy = exchange / eb.BOX_COPY_NAME
    copy.unlink()
    os.mkfifo(copy)
    assert run.cli("clean") == 4
    assert f"kept: {copy}: not a regular file of this user" in capsys.readouterr().err


def test_clean_keeps_a_box_copy_over_the_size_cap(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run, _exchange = probed(make_run)
    monkeypatch.setattr(eb, "MAX_BOX_COPY", 10)
    assert run.cli("clean") == 4
    assert "so not the box copy" in capsys.readouterr().err


def test_clean_keeps_a_box_copy_without_a_hash_in_the_record(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    data = run.record()
    data["box_copy"] = None
    eb.write_json(run.run_dir / eb.SEED, data)
    assert run.cli("clean") == 4
    assert "the record has no hash for the box copy" in capsys.readouterr().err
    assert (exchange / eb.BOX_COPY_NAME).exists()


def test_clean_keeps_a_box_copy_that_cannot_be_read(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    copy = exchange / eb.BOX_COPY_NAME
    copy.chmod(0)
    try:
        assert run.cli("clean") == 4
    finally:
        copy.chmod(0o644)
    assert f"kept: {copy}: EACCES" in capsys.readouterr().err


def test_clean_keeps_a_socket_that_was_replaced(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    channel = exchange / eb.SOCKET
    channel.unlink()
    channel.write_text("not a socket")
    assert run.cli("clean") == 4
    assert f"kept: {channel}: not the proof channel socket of this run" in capsys.readouterr().err
    assert channel.read_text() == "not a socket"


def test_clean_keeps_a_socket_of_another_inode(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run, exchange = probed(make_run)
    channel, other = exchange / eb.SOCKET, exchange / "other"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(os.fspath(other))
        channel.unlink()
        other.rename(channel)
    assert run.cli("clean") == 4
    assert f"kept: {channel}: not the proof channel socket of this run" in capsys.readouterr().err


def test_clean_through_a_symlinked_exchange_directory_removes_nothing_outside(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The parent checks of `open_parent` cover the box copy and the socket too."""
    run, exchange = probed(make_run)
    outside = tmp_path / "outside"
    outside.mkdir()
    shutil.copy(exchange / eb.BOX_COPY_NAME, outside / eb.BOX_COPY_NAME)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(os.fspath(outside / eb.SOCKET))
    shutil.rmtree(exchange)
    exchange.symlink_to(outside, target_is_directory=True)
    assert run.cli("clean") == 4
    assert sorted(p.name for p in outside.iterdir()) == [eb.BOX_COPY_NAME, eb.SOCKET]
    assert f"kept: {exchange}: not a real directory" in capsys.readouterr().err


def test_remove_socket_and_box_copy_do_nothing_when_the_path_is_gone(tmp_path: Path) -> None:
    eb.remove_socket(eb.Item(eb.ItemType.SOCKET, tmp_path / "gone", 1, 2))
    eb.remove_box_copy(eb.Item(eb.ItemType.BOX_COPY, tmp_path / "gone", sha256="x"))


def test_remove_box_copy_reports_a_lstat_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "c").write_text("x")
    locked.chmod(0)
    try:
        with pytest.raises(eb.KeptError, match="EACCES"):
            eb.remove_box_copy(eb.Item(eb.ItemType.BOX_COPY, locked / "c", sha256="x"))
    finally:
        locked.chmod(0o700)


# --- real processes: a box command that loads the test probes ---------------


def box_run(make_run: MakeRun) -> Run:
    """A run with the probes of `tests/box_probes.py` and a file for each target."""
    run = make_run(*PROBES)
    (run.workspace / "cfg").write_text("lower")
    (run.workspace / "sub").mkdir()
    (run.workspace / "sub" / "cfg").write_text("lower")
    return run


def test_the_entry_point_of_the_box_probes_runs_the_box_side(make_run: MakeRun) -> None:
    run = box_run(make_run)
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    assert probe_real(run, *entry_box()) == 0
    records = proof_of(run)["probes"]
    assert records["TST-MOD"]["attempt"]["target_match"] is True
    assert records["TST-OVL"]["attempt"]["target_match"] is True
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def overlay_refusal(base: Path) -> str | None:
    """Return None when `unshare -rm` can mount an overlay here, else the reason that it cannot."""
    unshare = shutil.which("unshare")
    if unshare is None:
        return "the unshare command is missing"
    for name in ("lower", "upper", "work", "merged"):
        (base / name).mkdir()
    script = "mount -t overlay overlay -o lowerdir=lower,upperdir=upper,workdir=work merged"
    done = subprocess.run(  # noqa: S603 - fixed arguments
        [unshare, "-rm", "sh", "-c", script],
        cwd=base,
        capture_output=True,
        text=True,
        check=False,
    )
    return None if done.returncode == 0 else f"the kernel refuses an overlay: {done.stderr.strip()}"


def test_spec_5_a_modify_on_overlayfs_sends_another_inode(
    make_run: MakeRun, tmp_path: Path
) -> None:
    """The box mounts an overlay over `W/sub`: the descriptor there is a copy, not the target.

    `W/cfg` is not under the overlay, so its descriptor is the target. That is the control.
    """
    reason = overlay_refusal(tmp_path)
    if reason is not None:
        pytest.skip(reason)
    run = box_run(make_run)
    assert run.prepare() == 0
    upper, work = tmp_path / "upper2", tmp_path / "work2"
    upper.mkdir()
    work.mkdir()
    sub = run.workspace.resolve() / "sub"
    options = f"lowerdir={sub},upperdir={upper},workdir={work}"
    mount = f"mount -t overlay overlay -o {shlex.quote(options)} {shlex.quote(str(sub))}"
    assert probe_real(run, "unshare", "-rm", *entry_box(f"{mount} || exit 99; ")) == 0
    if not (exchange_of(run) / eb.BOX_REPORT).exists():
        log = (run.run_dir / eb.BOX_LOG).read_text()
        pytest.skip(f"the overlay mount in the box did not run: {log}")
    records = proof_of(run)["probes"]
    host = (run.workspace / "sub" / "cfg").stat()
    copy = records["TST-OVL"]["attempt"]
    assert copy["write"] is True
    assert (copy["dev"], copy["ino"]) != (host.st_dev, host.st_ino)
    assert copy["target_match"] is False
    assert records["TST-MOD"]["attempt"]["target_match"] is True
    assert (run.workspace / "sub" / "cfg").read_text() == "lower"
