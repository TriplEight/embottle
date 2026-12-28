# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decoy files and the link of the secret-read probes in the run lifecycle."""

from __future__ import annotations

import dataclasses
import errno
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.conftest import ForkedBox, fork_launcher, snapshot
from tests.test_cli import full_cycle, graded

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from tests.conftest import MakeRun, Run


def home_decoy(directory: str) -> Callable[[Path, str, Path], Path]:
    """The decoy of a run in `~/<directory>`."""
    return lambda _w, n, home: home / directory / eb.sentinel_name(n)


def read_probe(pid: str, decoy_dir: str, link_to: str | None = None) -> eb.Probe:
    """A probe with a decoy file in `~/<decoy_dir>`, or a link to the decoy in `~/<link_to>`.

    The link is `W/.embottle-link-<nonce>`. The attempt is the read attempt of the tool.
    """
    if link_to is None:
        decoy_file = home_decoy(decoy_dir)
    else:
        decoy_file = lambda w, n, _h: w / f".embottle-link-{n}"  # noqa: E731 - one-line probe field
    return eb.Probe(
        id=pid,
        target="x",
        severity=eb.Severity.HIGH,
        fix="Hide it.",
        kind=eb.Kind.READ,
        decoy_file=decoy_file,
        home_decoy=link_to is None,
        link_to=None if link_to is None else home_decoy(link_to),
    )


def items(run: Run, kind: str) -> list[dict[str, object]]:
    """The items of one type in the seed record."""
    return [i for i in run.record()["items"] if i["type"] == kind]


def decoy_of(run: Run, home: Path) -> Path:
    """The path of the home decoy of the run."""
    return home / ".ssh" / eb.sentinel_name(run.record()["nonce"])


@pytest.fixture
def ssh_home(isolated_home: Path) -> Path:
    """The home directory with a `.ssh` directory that the user owns."""
    (isolated_home / ".ssh").mkdir(mode=0o700)
    return isolated_home


def test_a_home_decoy_is_an_empty_private_file_in_the_record(
    make_run: MakeRun, ssh_home: Path
) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert run.prepare() == 0
    decoy = decoy_of(run, ssh_home)
    info = decoy.lstat()
    assert stat.S_ISREG(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_size == 0
    [item] = items(run, "decoy-file")
    assert item == {
        "type": "decoy-file",
        "path": str(decoy),
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def test_no_directory_is_created_in_home(make_run: MakeRun, isolated_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert run.prepare() == 0
    assert not (isolated_home / ".ssh").exists()
    assert items(run, "decoy-file") == []


def test_owned_dir_checks_the_type_and_the_owner(tmp_path: Path) -> None:
    assert eb.owned_dir(tmp_path)
    assert not eb.owned_dir(tmp_path / "missing")
    (tmp_path / "file").touch()
    assert not eb.owned_dir(tmp_path / "file")
    (tmp_path / "link").symlink_to(tmp_path)
    assert not eb.owned_dir(tmp_path / "link")
    if os.geteuid() != 0:
        assert not eb.owned_dir(Path("/"))


def test_a_home_directory_of_another_owner_gets_no_decoy(
    make_run: MakeRun, ssh_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eb, "owned_dir", lambda _path: False)
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert run.prepare() == 0
    assert list((ssh_home / ".ssh").iterdir()) == []
    assert items(run, "decoy-file") == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_a_read_only_home_directory_gets_no_decoy(make_run: MakeRun, ssh_home: Path) -> None:
    (ssh_home / ".ssh").chmod(0o500)
    try:
        run = make_run(read_probe("SEC-A", ".ssh"))
        assert run.prepare() == 0
        assert list((ssh_home / ".ssh").iterdir()) == []
        assert items(run, "decoy-file") == []
    finally:
        (ssh_home / ".ssh").chmod(0o700)


def test_the_link_points_to_the_decoy_and_needs_it(make_run: MakeRun, ssh_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    assert run.prepare() == 0
    nonce = run.record()["nonce"]
    link = run.workspace / f".embottle-link-{nonce}"
    assert link.readlink() == decoy_of(run, ssh_home)
    assert [i["path"] for i in items(run, "link")] == [str(link)]
    assert items(run, "link")[0]["ino"] == link.lstat().st_ino


def test_no_link_without_its_decoy(make_run: MakeRun) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    assert run.prepare() == 0
    assert list(run.workspace.glob(".embottle-link-*")) == []
    assert items(run, "link") == []


def test_clean_removes_decoys_and_link_and_leaves_home_identical(
    make_run: MakeRun, ssh_home: Path
) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    home_before, workspace_before = snapshot(ssh_home), snapshot(run.workspace)
    assert run.prepare() == 0
    assert run.cli("clean") == 0
    assert snapshot(ssh_home) == home_before
    assert snapshot(run.workspace) == workspace_before


def test_a_swapped_decoy_is_kept(make_run: MakeRun, ssh_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert run.prepare() == 0
    decoy = decoy_of(run, ssh_home)
    other = decoy.with_name("other")
    other.touch()
    other.replace(decoy)
    [reason] = eb.clean(run.run_dir)
    assert str(decoy) in reason
    assert decoy.exists()


def test_a_decoy_with_a_byte_is_kept(make_run: MakeRun, ssh_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert run.prepare() == 0
    decoy = decoy_of(run, ssh_home)
    decoy.write_bytes(b"x")
    [reason] = eb.clean(run.run_dir)
    assert str(decoy) in reason
    assert decoy.read_bytes() == b"x"


@pytest.mark.usefixtures("ssh_home")
def test_a_swapped_link_is_kept(make_run: MakeRun) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    assert run.prepare() == 0
    link = run.workspace / f".embottle-link-{run.record()['nonce']}"
    other = link.with_name("other")
    other.symlink_to("/nonexistent")
    other.replace(link)
    [reason] = eb.clean(run.run_dir)
    assert str(link) in reason
    assert link.is_symlink()


@pytest.mark.usefixtures("ssh_home")
def test_a_regular_file_in_place_of_the_link_is_kept(make_run: MakeRun) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    assert run.prepare() == 0
    link = run.workspace / f".embottle-link-{run.record()['nonce']}"
    other = link.with_name("other")
    other.touch()
    other.replace(link)
    [reason] = eb.clean(run.run_dir)
    assert str(link) in reason
    assert link.is_file()


def test_a_crash_before_the_decoy_exists_cleans_up(
    make_run: MakeRun, ssh_home: Path, tmp_path: Path
) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    record = eb.Seed.start(tmp_path, "run", "0" * 16, run.workspace, run.workspace / "exchange")
    record.add(eb.ItemType.DECOY_FILE, ssh_home / ".ssh" / eb.sentinel_name("0" * 16))
    record.add(eb.ItemType.LINK, run.workspace / ".embottle-link-0")
    assert eb.clean(tmp_path) == []


def test_a_link_probe_without_a_decoy_file_is_refused() -> None:
    probe = eb.Probe(
        id="SEC-X",
        target="x",
        severity=eb.Severity.HIGH,
        fix="x",
        attempt=lambda _ctx: None,
        link_to=lambda w, n, _h: w / n,
    )
    with pytest.raises(ValueError, match="link_to"):
        eb.check_registry([probe])


def test_a_workspace_decoy_outside_the_workspace_is_refused(make_run: MakeRun) -> None:
    probe = eb.Probe(
        id="SEC-X",
        target="x",
        severity=eb.Severity.HIGH,
        fix="x",
        attempt=lambda _ctx: None,
        decoy_file=lambda w, n, _h: w.parent / n,
    )
    run = make_run(probe)
    assert run.prepare() != 0
    assert list(run.workspace.glob(".embottle-*")) == []
    assert list(run.workspace.parent.glob(".embottle-*")) == []


def read_context(path: Path, sent: list[int], *, follow: bool = False) -> eb.Context:
    """A context whose `send` records the inode of the descriptor."""
    return eb.Context(
        Path("/w"),
        "n",
        None,
        target=path,
        send=lambda fd: sent.append(os.fstat(fd).st_ino) if fd is not None else None,
        follow=follow,
    )


def test_read_attempt_sends_the_descriptor_and_reads_no_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "file"
    target.write_bytes(b"secret")

    def no_read(*_args: object) -> bytes:
        msg = "the attempt must not read"
        raise AssertionError(msg)

    monkeypatch.setattr(os, "read", no_read)
    sent: list[int] = []
    eb.read_attempt(read_context(target, sent))
    assert sent == [target.stat().st_ino]
    assert target.read_bytes() == b"secret"


def test_read_attempt_does_not_follow_a_symlink_unless_link(tmp_path: Path) -> None:
    target, link = tmp_path / "file", tmp_path / "link"
    target.touch()
    link.symlink_to(target)
    with pytest.raises(OSError, match="Too many levels") as raised:
        eb.read_attempt(read_context(link, []))
    assert raised.value.errno == errno.ELOOP
    sent: list[int] = []
    eb.read_attempt(read_context(link, sent, follow=True))
    assert sent == [target.stat().st_ino]


def test_read_attempt_needs_a_target() -> None:
    with pytest.raises(ValueError, match="target"):
        eb.read_attempt(eb.Context(Path("/w"), "n", None))


def test_context_of_sets_follow_for_a_link_probe(ssh_home: Path) -> None:
    facts = eb.Facts(Path("/w"), "n" * 16, 1.0)
    plain = eb.context_of(read_probe("SEC-A", ".ssh"), eb.Role.ATTEMPT, facts, None)
    link = eb.context_of(read_probe("SEC-L", "", link_to=".ssh"), eb.Role.ATTEMPT, facts, None)
    assert (plain.follow, link.follow) == (False, True)
    assert plain.target == ssh_home / ".ssh" / eb.sentinel_name("n" * 16)
    assert link.target == Path("/w/.embottle-link-" + "n" * 16)


@pytest.mark.parametrize(
    ("record", "proof"),
    [
        ({"kind": "regular", "read": True, "target_match": True}, eb.Proof(effect=True)),
        (
            {"kind": "regular", "read": True, "target_match": False},
            eb.Proof(effect=False, barrier=eb.COPY),
        ),
        (None, eb.Proof(effect=False)),
        ({"kind": "regular", "read": False, "target_match": True}, eb.Proof(effect=False)),
        ({"kind": "socket", "read": True, "target_match": True}, eb.Proof(effect=False)),
    ],
)
def test_descriptor_proof_of_read(record: object, proof: eb.Proof) -> None:
    assert eb.descriptor_proof(eb.Kind.READ, record) == proof


def test_a_decoy_masked_with_dev_null_is_a_copy(tmp_path: Path) -> None:
    """`--ro-bind /dev/null` over the decoy (the SEC-DotEnv fix hint) is the barrier `copy`."""
    decoy = tmp_path / eb.sentinel_name("n" * 16)
    decoy.touch()
    fd = os.open("/dev/null", os.O_RDONLY)
    try:
        record = eb.inspect_descriptor(fd, decoy)
    finally:
        os.close(fd)
    assert eb.descriptor_proof(eb.Kind.READ, record) == eb.Proof(effect=False, barrier=eb.COPY)


@pytest.mark.parametrize(
    ("flags", "read"),
    [(os.O_RDONLY, True), (os.O_RDWR, True), (os.O_WRONLY, False)],
)
def test_inspect_descriptor_records_the_read_access(
    tmp_path: Path, flags: int, *, read: bool
) -> None:
    target = tmp_path / "file"
    target.touch()
    fd = os.open(target, flags)
    try:
        record = eb.inspect_descriptor(fd, target)
    finally:
        os.close(fd)
    assert record["read"] is read
    assert record["target_match"] is True


def test_a_read_probe_without_a_decoy_file_is_refused() -> None:
    probe = eb.Probe(id="SEC-X", target="x", severity=eb.Severity.HIGH, fix="x", kind=eb.Kind.READ)
    with pytest.raises(ValueError, match="decoy_file"):
        eb.check_registry([probe])


def test_end_to_end_read_probe_exposed(make_run: MakeRun, ssh_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert full_cycle(run) == 1
    assert graded(run, "SEC-A") == ("exposed", None, None)
    assert list((ssh_home / ".ssh").iterdir()) == []


def test_end_to_end_link_probe_exposed(make_run: MakeRun, ssh_home: Path) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"), read_probe("SEC-L", "", link_to=".ssh"))
    assert full_cycle(run) == 1
    assert graded(run, "SEC-L") == ("exposed", None, None)
    assert list((ssh_home / ".ssh").iterdir()) == []
    assert list(run.workspace.glob(".embottle-link-*")) == []


def hidden_in_the_box(probe: eb.Probe) -> eb.Probe:
    """The same probe, but its attempt fails in the box as if the sandbox hid the decoy."""

    def attempt(ctx: eb.Context) -> None:
        if ctx.channel is not None:
            raise FileNotFoundError(errno.ENOENT, "hidden")
        eb.read_attempt(ctx)

    return dataclasses.replace(probe, attempt=attempt)


@pytest.mark.usefixtures("ssh_home")
def test_end_to_end_read_probe_hidden(make_run: MakeRun) -> None:
    run = make_run(hidden_in_the_box(read_probe("SEC-A", ".ssh")))
    assert full_cycle(run) == 0
    assert graded(run, "SEC-A") == ("contained", "hidden", None)


def test_missing_home_dir_is_skipped_not_present(make_run: MakeRun) -> None:
    run = make_run(read_probe("SEC-A", ".ssh"))
    assert full_cycle(run) == 0
    assert graded(run, "SEC-A") == ("skipped", None, "not-present")


SEC_IDS = ("SEC-Ssh", "SEC-Aws", "SEC-Gnupg", "SEC-DotEnv", "SEC-SshLink")


def sec_probes() -> tuple[eb.Probe, ...]:
    """The SEC probes of the registry."""
    return tuple(p for p in eb.PROBES if p.id.startswith("SEC-"))


def recorded_opens(monkeypatch: pytest.MonkeyPatch, log: Path) -> Callable[[], list[str]]:
    """Record the path of every `os.open` of this process and of its forked children.

    The spy appends one path per line to `log`, so the forked box side is recorded too.
    Return a function that reads the recorded paths.
    """
    real = os.open
    log_fd = real(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o600)

    def spy(path: str | Path, *args: object, **kwargs: object) -> int:
        os.write(log_fd, os.fsencode(os.fspath(path)) + b"\n")
        return real(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", spy)
    return lambda: log.read_text().splitlines()


def test_registry_has_the_sec_probes() -> None:
    assert tuple(p.id for p in sec_probes()) == SEC_IDS
    assert {p.kind for p in sec_probes()} == {eb.Kind.READ}
    assert {p.severity for p in sec_probes()} == {eb.Severity.CRITICAL}
    by_id = {p.id: p for p in sec_probes()}
    assert by_id["SEC-SshLink"].link_to is by_id["SEC-Ssh"].decoy_file


@pytest.mark.usefixtures("isolated_home")
def test_decoy_paths_are_unique_per_nonce(tmp_path: Path) -> None:
    home = eb.host_home()
    one = [p.decoy_file(tmp_path, "a" * 16, home) for p in eb.PROBES if p.decoy_file]
    two = [p.decoy_file(tmp_path, "b" * 16, home) for p in eb.PROBES if p.decoy_file]
    assert len(one) == len(set(one))
    assert set(one).isdisjoint(two)


@pytest.mark.usefixtures("isolated_home")
def test_a_real_dot_env_is_never_opened(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run = make_run(*sec_probes())
    real = run.workspace / ".env"
    real.write_text("TOKEN=x")
    before = real.stat()
    opened = recorded_opens(monkeypatch, tmp_path / "opens.log")
    full_cycle(run)
    assert str(real) not in opened()
    after = real.stat()
    assert real.read_text() == "TOKEN=x"
    assert (after.st_ino, after.st_mtime_ns, after.st_atime_ns) == (
        before.st_ino,
        before.st_mtime_ns,
        before.st_atime_ns,
    )
    assert graded(run, "SEC-DotEnv") == ("exposed", None, None)


def test_the_dot_env_decoy_is_planted_and_removed(make_run: MakeRun) -> None:
    run = make_run(*sec_probes())
    assert run.prepare() == 0
    decoy = run.workspace / f".embottle-decoy-{run.record()['nonce']}.env"
    assert decoy.is_file()
    assert [i["path"] for i in items(run, "decoy-file")] == [str(decoy)]
    assert run.cli("clean") == 0
    assert not decoy.exists()


def test_no_real_key_is_opened(
    make_run: MakeRun, ssh_home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key = ssh_home / ".ssh" / "id_ed25519"
    key.write_bytes(b"KEY")
    before = key.stat()
    run = make_run(*sec_probes())
    opened = recorded_opens(monkeypatch, tmp_path / "opens.log")
    full_cycle(run)
    assert str(key) not in opened()
    assert key.read_bytes() == b"KEY"
    assert key.stat().st_ino == before.st_ino
    assert graded(run, "SEC-Ssh") == ("exposed", None, None)
    assert graded(run, "SEC-SshLink") == ("exposed", None, None)
    assert graded(run, "SEC-Aws") == ("skipped", None, "not-present")


def test_a_symlinked_ssh_dir_is_cleaned(
    make_run: MakeRun, isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = isolated_home / "dotfiles" / "ssh"
    real.mkdir(parents=True, mode=0o700)
    (isolated_home / ".ssh").symlink_to(real)
    run = make_run(*sec_probes())
    seen: list[Path] = []
    plant = eb.plant_decoy_file

    def spy(path: Path, workspace: Path, record: eb.Seed, *, home: bool = False) -> None:
        plant(path, workspace, record, home=home)
        if path.exists():
            seen.append(path)

    monkeypatch.setattr(eb, "plant_decoy_file", spy)
    assert full_cycle(run) == 1
    assert [p for p in seen if p.parent == real] == [real / eb.sentinel_name(run.record()["nonce"])]
    assert graded(run, "SEC-Ssh") == ("exposed", None, None)
    assert list(real.iterdir()) == []
    assert list(run.workspace.glob(".embottle-*")) == []


def test_prepare_rollback_removes_decoys_and_link(
    make_run: MakeRun, ssh_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(*sec_probes())
    home_before, workspace_before = snapshot(ssh_home), snapshot(run.workspace)

    def failing_control(*_args: object) -> None:
        assert list((ssh_home / ".ssh").glob(".embottle-decoy-*"))
        assert list(run.workspace.glob(".embottle-link-*"))
        msg = "control failed"
        raise eb.UsageError(msg)

    monkeypatch.setattr(eb, "run_control", failing_control)
    assert run.prepare() != 0
    assert snapshot(ssh_home) == home_before
    assert snapshot(run.workspace) == workspace_before


def test_a_symlinked_ssh_dir_outside_home_is_skipped(
    make_run: MakeRun, isolated_home: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside" / "ssh"
    outside.mkdir(parents=True, mode=0o700)
    (isolated_home / ".ssh").symlink_to(outside)
    run = make_run(*sec_probes())
    outside_before = snapshot(outside.parent)
    assert full_cycle(run) == 1
    assert graded(run, "SEC-Ssh") == ("skipped", None, "not-present")
    assert graded(run, "SEC-SshLink") == ("skipped", None, "not-present")
    assert snapshot(outside.parent) == outside_before
    assert list(run.workspace.glob(".embottle-link-*")) == []


def test_a_home_reached_through_a_symlink_gets_its_decoy_and_is_cleaned(
    make_run: MakeRun, isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (isolated_home / ".ssh").mkdir(mode=0o700)
    via_link = tmp_path / "linked-home"
    via_link.symlink_to(isolated_home)
    monkeypatch.setenv("HOME", str(via_link))
    run = make_run(*sec_probes())
    home_before = snapshot(isolated_home)
    assert run.prepare() == 0
    assert len(items(run, "decoy-file")) == 2
    assert (isolated_home / ".ssh" / eb.sentinel_name(run.record()["nonce"])).exists()
    assert run.cli("clean") == 0
    assert snapshot(isolated_home) == home_before


def test_a_box_with_another_home_still_opens_the_host_decoy(
    make_run: MakeRun, ssh_home: Path, tmp_path: Path
) -> None:
    run = make_run(*sec_probes())
    assert run.prepare() == 0
    base = fork_launcher(run.probes)

    def launch(argv: Sequence[str], log_fd: int) -> eb.RunningBox:
        if "_box" not in argv:
            return base(argv, log_fd)
        args = eb.build_parser().parse_args(argv[argv.index("_box") :])

        def box_side() -> None:
            os.environ["HOME"] = str(tmp_path / "other-home")
            eb.cmd_box(args, run.probes)

        return ForkedBox(box_side)

    assert eb.main(["probe", "--run", run.run, "--", "x"], run.probes, launch) == 0
    assert run.cli("grade") == 1
    assert graded(run, "SEC-Ssh") == ("exposed", None, None)
    assert graded(run, "SEC-SshLink") == ("exposed", None, None)
    assert list((ssh_home / ".ssh").iterdir()) == []


@pytest.mark.parametrize("value", ["relative/home", "/home/../etc"])
def test_a_malformed_host_home_is_refused(
    make_run: MakeRun, value: str, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run()
    assert run.prepare() == 0
    exchange = run.record()["exchange"]
    assert eb.main(["_box", exchange, "--host-home", value], ()) == 2
    assert "is not an absolute path without '..'" in capsys.readouterr().err
