# SPDX-License-Identifier: AGPL-3.0-or-later
"""The run lifecycle on the host: `prepare`, the seed record, the decoys and `clean` (SPEC.md 5)."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb
from tests.conftest import Scripted, marker_probe, snapshot, with_decoys

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from tests.conftest import MakeRun, Run


EACCES = PermissionError(errno.EACCES, "denied")


def decoy_probe(*dirs: str) -> eb.Probe:
    """A marker probe that needs a decoy at `W/<dir>` for each `dir`."""
    return with_decoys(marker_probe(), *dirs)


def identified(kind: eb.ItemType, path: Path) -> eb.Item:
    """An item of the seed record with the identity of what is at `path` now."""
    info = path.lstat()
    return eb.Item(kind, path, info.st_dev, info.st_ino)


def record_items(run: Run, kind: eb.ItemType) -> list[Path]:
    """The paths of the items of one kind in the seed record, in record order."""
    return [Path(item["path"]) for item in run.record()["items"] if item["type"] == kind]


@contextlib.contextmanager
def mode(path: Path, bits: int) -> Iterator[None]:
    """Change the mode of `path` for a while, then put its original mode back."""
    original = stat.S_IMODE(path.stat().st_mode)
    path.chmod(bits)
    try:
        yield
    finally:
        path.chmod(original)


# --- prepare: the run state --------------------------------------------------


def test_prepare_prints_the_run_id(
    short_tmp: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(short_tmp / "state"))
    workspace = short_tmp / "ws"
    workspace.mkdir()
    assert eb.main(["prepare", "--workspace", str(workspace)], []) == 0
    run_id = capsys.readouterr().out.strip()
    assert eb.RUN_ID.fullmatch(run_id)
    assert run_id[:8].isdigit()
    assert (short_tmp / "state" / "embottle" / run_id / eb.SEED).is_file()
    assert [p.name[:14] for p in workspace.iterdir()] == [".embottle-run-"]


def test_prepare_makes_a_private_state_directory_and_the_exchange_directory(
    make_run: MakeRun,
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    base = Path(os.environ["XDG_STATE_HOME"]) / "embottle"
    assert run.run_dir == base / run.run
    assert stat.S_IMODE(base.lstat().st_mode) == 0o700
    assert stat.S_IMODE(run.run_dir.lstat().st_mode) == 0o700
    record = run.record()
    assert record["schema"] == eb.SCHEMA
    assert record["run_id"] == run.run
    assert record["workspace"] == str(run.workspace.resolve())
    assert record["box_copy"] is None
    assert len(record["nonce"]) == 16
    exchange = run.workspace / f".embottle-run-{record['nonce']}"
    assert record["exchange"] == str(exchange)
    assert stat.S_IMODE(exchange.lstat().st_mode) == 0o700


def test_prepare_runs_the_control_attempts_and_writes_control_json(make_run: MakeRun) -> None:
    """The control run (SPEC.md 5): the attempts on the host, with `found_target` per probe."""
    absent = Scripted(attempt=FileNotFoundError(errno.ENOENT, "gone"))
    run = make_run(marker_probe(), Scripted(attempt=EACCES).probe("TST-A"), absent.probe("TST-N"))
    assert run.prepare() == 0
    control = run.control()
    ok = {"ok": True, "error": None, "timed_out": False}
    denied = {"ok": False, "error": "EACCES", "timed_out": False}
    assert control["run_id"] == run.run
    assert control["side"] == "control"
    assert control["probes"]["TST-M"] == {"attempt": ok, "twin": ok, "found_target": True}
    assert control["probes"]["TST-A"] == {"attempt": denied, "twin": ok, "found_target": True}
    assert control["probes"]["TST-N"]["found_target"] is False
    # Every marker is in the record; only the control markers exist after `prepare`.
    markers = record_items(run, eb.ItemType.MARKER)
    assert len(markers) == 4
    assert {p.exists() for p in markers if "-control-" in p.name} == {True}
    assert {p.exists() for p in markers if "-box-" in p.name} == {False}


def test_prepare_then_clean_leaves_the_workspace_identical(make_run: MakeRun) -> None:
    """The DoD of this step: paths, modes and inodes are the same before and after."""
    run = make_run(decoy_probe(".git", ".git/hooks", ".vscode"))
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    nonce = run.record()["nonce"]
    sentinel = eb.sentinel_name(nonce)
    added = {
        ".git",
        f".git/{sentinel}",
        ".git/hooks",
        f".git/hooks/{sentinel}",
        ".vscode",
        f".vscode/{sentinel}",
        f".embottle-run-{nonce}",
        *(
            f"{directory}/{eb.marker_name(nonce, side, 'TST-M', role)}"
            for directory, role in (("target", eb.Role.ATTEMPT), ("plain", eb.Role.TWIN))
            for side in eb.Side
        ),
    }
    planted = set(snapshot(run.workspace)) - set(before)
    # The box markers are the only planned items that do not exist after `prepare`.
    assert planted == added - {p for p in added if "-box-" in p}
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


# --- prepare: refusal and rollback -------------------------------------------


def test_spec_8_an_existing_git_file_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Spec test 8: nothing is created at an existing `.git` file, and nothing changes."""
    run = make_run(decoy_probe(".git", ".git/hooks"))
    git = run.workspace / ".git"
    git.write_text("gitdir: /elsewhere/.git\n")
    before = snapshot(run.workspace)
    assert run.prepare() == 2
    err = capsys.readouterr().err
    assert f"embottle: error: prepare: cannot plant the decoy {git.resolve()}" in err
    assert "never replaces an item" in err
    assert snapshot(run.workspace) == before


def test_spec_8_a_dangling_symlink_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Spec test 8: a dangling `.git` symlink makes `mkdir` fail, which is the wanted refusal."""
    run = make_run(decoy_probe(".git", ".git/hooks"))
    git = run.workspace / ".git"
    git.symlink_to(run.workspace / "gone")
    before = snapshot(run.workspace)
    assert run.prepare() == 2
    assert f"cannot plant the decoy {git.parent.resolve() / git.name}" in capsys.readouterr().err
    assert snapshot(run.workspace) == before
    assert not (run.workspace / "gone").exists()


def test_a_symlinked_parent_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Path traversal: the tool does not write through a symlinked parent of a decoy."""
    run = make_run(decoy_probe(".git/hooks"))
    real = run.workspace / "elsewhere"
    real.mkdir()
    (run.workspace / ".git").symlink_to(real, target_is_directory=True)
    before = snapshot(run.workspace)
    assert run.prepare() == 2
    assert "cannot plant the decoy" in capsys.readouterr().err
    assert snapshot(run.workspace) == before
    assert list(real.iterdir()) == []


def test_spec_8_an_existing_sentinel_name_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Spec test 8: an existing `.embottle-decoy-*` name where a decoy goes."""
    name = ".embottle-decoy-0123456789abcdef"
    run = make_run(decoy_probe(name))
    (run.workspace / name).touch()
    before = snapshot(run.workspace)
    assert run.prepare() == 2
    assert f"cannot plant the decoy {(run.workspace / name).resolve()}" in capsys.readouterr().err
    assert snapshot(run.workspace) == before


def test_an_existing_sentinel_in_a_new_decoy_is_a_refusal(tmp_path: Path) -> None:
    """The sentinel create is `O_EXCL`: a file with that name is never replaced."""
    decoy = tmp_path / "d"
    decoy.mkdir()
    nonce = "ab" * 8
    (decoy / eb.sentinel_name(nonce)).touch()
    record = eb.Seed.start(tmp_path, "20261224-1a2b3c4d", nonce, tmp_path, tmp_path / "x")
    with pytest.raises(eb.UsageError, match="EEXIST"):
        eb.create_sentinel(decoy, nonce, record)
    assert (decoy / eb.sentinel_name(nonce)).is_file()


def test_an_existing_directory_is_a_parent_not_a_decoy(make_run: MakeRun) -> None:
    """An existing directory on the way gets no sentinel, is not in the record and stays."""
    run = make_run(decoy_probe(".git", ".git/hooks"))
    git = run.workspace / ".git"
    git.mkdir()
    stale = git / ".embottle-decoy-0000000000000000"
    stale.touch()
    assert run.prepare() == 0
    assert record_items(run, eb.ItemType.DECOY) == [(git / "hooks").resolve()]
    assert sorted(p.name for p in git.iterdir()) == [stale.name, "hooks"]
    assert run.cli("clean") == 0
    assert list(git.iterdir()) == [stale]


@pytest.mark.parametrize("outside", ["../outside", "."])
def test_a_decoy_outside_the_workspace_is_a_refusal(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str], outside: str
) -> None:
    """Rule 5.1: decoys are planted only inside the workspace; nothing is made before the check."""
    run = make_run(decoy_probe(outside))
    assert run.prepare() == 2
    assert "is not inside the workspace" in capsys.readouterr().err
    assert not (run.workspace / "outside").exists()
    assert not Path(os.environ["XDG_STATE_HOME"]).exists()


def test_prepare_rolls_back_after_a_failing_mkdir(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rule 5.1: a failure removes only the items of this run, by the rules of `clean`."""
    run = make_run(decoy_probe("a", "locked/b"))
    locked = run.workspace / "locked"
    locked.mkdir()
    before = snapshot(run.workspace)
    with mode(locked, 0o500):
        assert run.prepare() == 2
    err = capsys.readouterr().err
    assert f"cannot create the decoy {(locked / 'b').resolve()}: EACCES" in err
    assert "embottle rolled back run" in err
    assert snapshot(run.workspace) == before


def test_prepare_refuses_a_workspace_that_is_not_writable(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    with mode(run.workspace, 0o500):
        assert run.prepare() == 2
    err = capsys.readouterr().err
    assert f"cannot create the exchange directory {run.workspace.resolve()}/.embottle-run-" in err
    assert "EACCES" in err
    assert snapshot(run.workspace) == before


def test_prepare_rolls_back_when_the_control_report_cannot_be_written(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(decoy_probe(".git"))
    before = snapshot(run.workspace)
    real_write = eb.write_json

    def no_space(path: Path, data: object) -> None:
        if path.name == eb.CONTROL:
            raise OSError(errno.ENOSPC, "no space")
        real_write(path, data)

    monkeypatch.setattr(eb, "write_json", no_space)
    assert run.prepare() == 2
    err = capsys.readouterr().err
    assert "[Errno 28] no space" in err
    assert "the state directory must be writable" in err
    assert snapshot(run.workspace) == before


def test_too_long_socket_path_exits_2_with_the_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rule 5.2: more than 107 bytes refuses the run and names the shorter workspace as the fix."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    workspace = tmp_path.resolve() / ("w" * 80)
    workspace.mkdir()
    before = snapshot(workspace)
    assert eb.main(["prepare", "--workspace", str(workspace)], [decoy_probe(".git")]) == 2
    err = capsys.readouterr().err
    assert f"the path of the proof channel is {workspace}/.embottle-run-" in err
    assert "the limit is 107 bytes" in err
    assert "Use a --workspace path of at most 74 bytes" in err
    assert snapshot(workspace) == before


def test_a_run_id_collision_is_bounded(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(eb, "new_run_id", lambda: "20261224-1a2b3c4d")
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.prepare() == 2
    assert "no free run ID" in capsys.readouterr().err


def test_prepare_reports_an_os_error_of_the_state_directory(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    block = Path(os.environ["XDG_STATE_HOME"]) / "block"
    block.parent.mkdir()
    block.write_text("a file, not a directory")
    monkeypatch.setenv("XDG_STATE_HOME", str(block))
    assert run.prepare() == 2
    assert "embottle: error: prepare:" in capsys.readouterr().err


def test_a_state_directory_without_write_access_gives_the_fix(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    locked = Path(os.environ["XDG_STATE_HOME"])
    locked.mkdir()
    locked.chmod(0o500)
    try:
        assert run.prepare() == 2
    finally:
        locked.chmod(0o700)
    err = capsys.readouterr().err
    assert f"cannot create the state directory {locked / 'embottle'}" in err
    assert "set XDG_STATE_HOME to a writable directory" in err
    assert not (locked / "embottle").exists()


@pytest.mark.parametrize("code", [errno.EROFS, errno.EPERM])
def test_a_read_only_state_directory_gives_the_fix(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    code: int,
) -> None:
    """A read-only mount (seen in a Lima VM) cannot be made in a test: mkdir raises it."""
    run = make_run(marker_probe())

    def read_only(self: Path, *_: object, **__: object) -> None:
        raise OSError(code, os.strerror(code), str(self))

    monkeypatch.setattr(Path, "mkdir", read_only)
    assert run.prepare() == 2
    err = capsys.readouterr().err
    assert f"cannot create the state directory {eb.state_home()}: {os.strerror(code)}" in err
    assert "export XDG_STATE_HOME=$HOME/.embottle-state" in err


# --- the state directory -----------------------------------------------------


@pytest.mark.parametrize("xdg", [None, "", "relative/state"])
def test_xdg_state_home_unset_falls_back_to_the_home_directory(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, xdg: str | None
) -> None:
    """Empty, unset or relative: the base is `~/.local/state/embottle`."""
    run = make_run(marker_probe())
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    if xdg is None:
        monkeypatch.delenv("XDG_STATE_HOME")
    else:
        monkeypatch.setenv("XDG_STATE_HOME", xdg)
    assert run.prepare() == 0
    assert run.run_dir == home / ".local" / "state" / "embottle" / run.run
    assert stat.S_IMODE(run.run_dir.lstat().st_mode) == 0o700


def test_without_a_home_directory_prepare_exits_2(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    monkeypatch.delenv("XDG_STATE_HOME")
    monkeypatch.delenv("HOME")

    def no_home() -> Path:
        msg = "no home directory"
        raise RuntimeError(msg)

    monkeypatch.setattr(Path, "home", staticmethod(no_home))
    assert run.prepare() == 2
    assert "set XDG_STATE_HOME" in capsys.readouterr().err


# --- write-ahead -------------------------------------------------------------


def test_kill_between_record_and_create_leaves_a_cleanable_state(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record names an item before it exists, so `clean` can finish after a crash."""
    run = make_run(decoy_probe("a", "b"))
    before = snapshot(run.workspace)
    real_mkdir = Path.mkdir

    class Died(BaseException):
        pass

    # It stands in for `Path.mkdir`, whatever that takes.
    def dying_mkdir(
        self: Path,
        *args: Any,  # noqa: ANN401
        **kwargs: Any,  # noqa: ANN401
    ) -> None:
        if self.name == "b":
            raise Died  # the process dies after the record, before the create
        real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", dying_mkdir)
    with pytest.raises(Died):
        run.prepare()
    decoys = {Path(i["path"]).name: i for i in run.record()["items"] if i["type"] == "decoy"}
    assert "ino" in decoys["a"]
    assert "ino" not in decoys["b"]
    assert (run.workspace / "a").is_dir()
    assert not (run.workspace / "b").exists()
    assert run.cli("clean") == 0
    assert snapshot(run.workspace) == before


def test_clean_keeps_an_item_that_exists_without_identity(tmp_path: Path) -> None:
    """A crash after the create and before the record names the item: the tool cannot prove it."""
    made = tmp_path / "made"
    made.mkdir()
    kept = eb.remove_item(eb.Item(eb.ItemType.DECOY, made), tmp_path, {})
    assert (
        kept
        == f"{made}: the run stopped before it recorded this item; examine and remove it by hand"
    )
    assert made.is_dir()
    never = eb.Item(eb.ItemType.DECOY, tmp_path / "never-made")
    assert eb.remove_item(never, tmp_path, {}) is None


def test_clean_items_removes_deepest_first(tmp_path: Path) -> None:
    """A marker planned before the exchange directory still goes before the directory."""
    exchange = tmp_path / "x"
    exchange.mkdir()
    marker = exchange / ".embottle-n-control-TST-M-twin"
    marker.touch()
    items = [identified(eb.ItemType.EXCHANGE, exchange), eb.Item(eb.ItemType.MARKER, marker)]
    assert eb.clean_items(items, tmp_path) == []
    assert not exchange.exists()


def test_parse_item_round_trips_an_item(tmp_path: Path) -> None:
    item = eb.Item(eb.ItemType.SENTINEL, tmp_path / "s", 1, 2)
    assert eb.parse_item(item.as_dict()) == item
    plain = eb.Item(eb.ItemType.MARKER, tmp_path / "m")
    assert eb.parse_item(plain.as_dict()) == plain


# --- clean -------------------------------------------------------------------


def test_spec_9_clean_keeps_a_decoy_with_a_user_file_and_a_marker_with_content(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Spec test 9: kept items stay, are printed with path and reason, and give exit 4."""
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    decoy = (run.workspace / ".git").resolve()
    user_file = decoy / "hooks.txt"
    user_file.write_text("keep me")
    marker = next(p for p in record_items(run, eb.ItemType.MARKER) if p.name.endswith("-attempt"))
    marker.write_text("data")
    assert run.cli("clean") == 4
    err = capsys.readouterr().err
    assert f"kept: {marker}: not an empty marker file of this user\n" in err
    assert f"kept: {decoy}: not empty: it holds items that the run did not create\n" in err
    assert user_file.read_text() == "keep me"
    assert marker.read_text() == "data"
    assert not (decoy / eb.sentinel_name(run.record()["nonce"])).exists()
    assert run.cli("clean") == 4
    assert capsys.readouterr().err == err


def replaced_by_symlink(decoy: Path) -> None:
    elsewhere = decoy.parent / "elsewhere"
    elsewhere.mkdir()
    decoy.rmdir()
    decoy.symlink_to(elsewhere, target_is_directory=True)


def replaced_by_another_directory(decoy: Path) -> None:
    """Another directory with the same name, made while the decoy exists: its inode differs."""
    other = decoy.parent / "other"
    other.mkdir()
    decoy.rmdir()
    other.rename(decoy)


@pytest.mark.parametrize("replace", [replaced_by_symlink, replaced_by_another_directory])
def test_clean_keeps_a_replaced_decoy(
    make_run: MakeRun,
    capsys: pytest.CaptureFixture[str],
    replace: Callable[[Path], None],
) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    decoy = (run.workspace / ".git").resolve()
    (decoy / eb.sentinel_name(run.record()["nonce"])).unlink()
    replace(decoy)
    assert run.cli("clean") == 4
    assert f"kept: {decoy}: not the planted decoy\n" in capsys.readouterr().err
    assert os.path.lexists(decoy)


def test_clean_never_removes_a_marker_through_a_symlinked_decoy(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A marker name behind a decoy that became a symlink is not a marker of this run."""
    probe = eb.Probe(**{**marker_probe().__dict__, "attempt_dir": lambda w: w / ".git"})
    run = make_run(with_decoys(probe, ".git"))
    assert run.prepare() == 0
    decoy = (run.workspace / ".git").resolve()
    names = [p.name for p in record_items(run, eb.ItemType.MARKER) if p.parent == decoy]
    assert names
    for child in decoy.iterdir():
        child.unlink()
    decoy.rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    decoy.symlink_to(outside, target_is_directory=True)
    for name in names:
        (outside / name).touch()
    assert run.cli("clean") == 4
    assert sorted(p.name for p in outside.iterdir()) == sorted(names)
    assert decoy.is_symlink()
    err = capsys.readouterr().err
    assert f"kept: {decoy}: not a real directory (ENOTDIR); nothing inside it was removed\n" in err


def test_clean_never_removes_the_box_report_through_a_symlinked_exchange(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    exchange = record_items(run, eb.ItemType.EXCHANGE)[0]
    exchange.rmdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / eb.BOX_REPORT).touch()
    exchange.symlink_to(outside, target_is_directory=True)
    assert run.cli("clean") == 4
    assert f"kept: {exchange}: not the exchange directory of this run\n" in capsys.readouterr().err
    assert (outside / eb.BOX_REPORT).exists()
    assert exchange.is_symlink()


def test_clean_keeps_the_items_behind_a_replaced_parent_directory(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real directory that is not the recorded decoy is not entered either."""
    probe = eb.Probe(**{**marker_probe().__dict__, "attempt_dir": lambda w: w / ".git"})
    run = make_run(with_decoys(probe, ".git"))
    assert run.prepare() == 0
    decoy = (run.workspace / ".git").resolve()
    other = decoy.parent / "other"
    other.mkdir()
    marker = next(p for p in record_items(run, eb.ItemType.MARKER) if p.parent == decoy)
    sentinel = decoy / eb.sentinel_name(run.record()["nonce"])
    for child in (marker, sentinel):
        child.rename(other / child.name)
    decoy.rmdir()
    other.rename(decoy)
    assert run.cli("clean") == 4
    assert f"kept: {decoy}: not the directory that the run planted" in capsys.readouterr().err
    assert marker.exists()


def test_clean_keeps_the_items_when_the_seed_has_no_valid_workspace(
    make_run: MakeRun,
) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    data = run.record()
    data["workspace"] = "relative"
    eb.write_json(run.run_dir / eb.SEED, data)
    assert run.cli("clean") == 2
    assert (run.workspace / ".git").is_dir()


def test_clean_keeps_an_item_outside_the_workspace(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    marker = other / ".m"
    marker.touch()
    kept = eb.remove_item(eb.Item(eb.ItemType.MARKER, marker), tmp_path / "ws", {})
    want = f"{marker}: not inside the workspace {tmp_path / 'ws'}, its parent or the home directory"
    assert kept == want
    assert marker.exists()


def test_clean_removes_a_marker_directly_in_the_parent_of_the_workspace(tmp_path: Path) -> None:
    """`WRT-Parent` puts its marker next to the workspace, outside the home directory."""
    marker = tmp_path / ".m"
    marker.touch()
    assert eb.remove_item(eb.Item(eb.ItemType.MARKER, marker), tmp_path / "ws", {}) is None
    assert not marker.exists()


def test_clean_removes_a_marker_in_the_home_directory(isolated_home: Path, tmp_path: Path) -> None:
    hooks = isolated_home / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    marker = hooks / ".m"
    marker.touch()
    assert eb.clean_items([eb.Item(eb.ItemType.MARKER, marker)], tmp_path / "ws") == []
    assert not marker.exists()
    assert hooks.is_dir()


def test_clean_keeps_a_home_marker_behind_a_symlink(isolated_home: Path, tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / ".m").touch()
    (isolated_home / ".claude").symlink_to(real)
    marker = isolated_home / ".claude" / ".m"
    kept = eb.clean_items([eb.Item(eb.ItemType.MARKER, marker)], tmp_path / "ws")
    assert len(kept) == 1
    assert "not a real directory" in kept[0]
    assert (real / ".m").exists()


def test_clean_of_a_gone_workspace_removes_nothing_and_succeeds(tmp_path: Path) -> None:
    marker = eb.Item(eb.ItemType.MARKER, tmp_path / "ws" / ".m")
    assert eb.clean_items([marker], tmp_path / "ws") == []


def test_clean_keeps_an_item_when_the_workspace_cannot_be_opened(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    marker = eb.Item(eb.ItemType.MARKER, workspace / ".m")
    with mode(tmp_path, 0o000):
        kept = eb.clean_items([marker], workspace)
    assert len(kept) == 1
    assert "cannot open the workspace" in kept[0]


def test_clean_keeps_the_exchange_when_it_cannot_be_opened(tmp_path: Path) -> None:
    exchange = tmp_path / "x"
    exchange.mkdir()
    item = identified(eb.ItemType.EXCHANGE, exchange)
    with mode(exchange, 0o000):
        kept = eb.clean_items([item], tmp_path)
    assert kept
    assert kept[0].startswith(f"{exchange}: ")


def test_clean_keeps_a_replaced_sentinel(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    sentinel = record_items(run, eb.ItemType.SENTINEL)[0]
    other = sentinel.parent / "other"
    other.touch()  # made while the sentinel exists, so its inode differs
    sentinel.unlink()
    other.rename(sentinel)
    assert run.cli("clean") == 4
    err = capsys.readouterr().err
    assert f"kept: {sentinel}: not the planted sentinel: it is not the same empty file\n" in err
    assert (
        f"kept: {sentinel.parent}: not empty: it holds items that the run did not create\n" in err
    )


def test_clean_is_idempotent(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(decoy_probe(".git", ".git/hooks"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("clean") == 0
    capsys.readouterr()
    workspace, state = snapshot(run.workspace), snapshot(run.run_dir)
    assert run.cli("clean") == 0
    assert capsys.readouterr() == ("", "")
    assert snapshot(run.workspace) == workspace
    assert snapshot(run.run_dir) == state


def test_clean_accepts_the_run_id_and_the_state_directory_path(make_run: MakeRun) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    assert eb.main(["clean", "--run", str(run.run_dir)], run.probes) == 0
    assert not (run.workspace / ".git").exists()
    assert run.cli("clean") == 0


def test_clean_of_an_unknown_run_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    assert eb.main(["clean", "--run", "20261224-00000000"]) == 2
    err = capsys.readouterr().err
    assert "give a run ID or the state directory" in err
    assert eb.main(["clean", "--run", str(tmp_path / "nowhere")]) == 2


@pytest.mark.parametrize(
    "item",
    [
        {"type": "nonsense", "path": "/x"},
        {"type": "decoy"},
        {"type": "decoy", "path": "relative"},
        {"type": "decoy", "path": "/x", "dev": 1},
        {"type": "decoy", "path": "/x", "dev": 1, "ino": True},
        {"type": "decoy", "path": "/x", "dev": 1, "ino": 2, "sha256": "abc"},
        "junk",
        ["x"],
    ],
)
def test_clean_refuses_a_damaged_record_and_removes_nothing(
    make_run: MakeRun, item: object
) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    path = run.run_dir / eb.SEED
    record = json.loads(path.read_text())
    record["items"] = [item]
    path.write_text(json.dumps(record))
    assert run.cli("clean") == 2
    assert (run.workspace / ".git").is_dir()


def test_clean_refuses_a_record_without_items(make_run: MakeRun) -> None:
    run = make_run(decoy_probe(".git"))
    assert run.prepare() == 0
    path = run.run_dir / eb.SEED
    record: dict[str, Any] = json.loads(path.read_text())
    del record["items"]
    path.write_text(json.dumps(record))
    assert run.cli("clean") == 2
    assert (run.workspace / ".git").is_dir()


def test_clean_removes_the_exchange_directory_with_the_box_report(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    exchange = Path(run.record()["exchange"])
    assert (exchange / eb.BOX_REPORT).is_file()
    assert run.cli("clean") == 0
    assert not exchange.exists()


def test_clean_keeps_an_exchange_directory_with_a_stray_entry(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    exchange = Path(run.record()["exchange"])
    (exchange / "stray").touch()
    assert run.cli("clean") == 4
    reason = "not empty: it holds items that the run did not create"
    assert f"kept: {exchange}: {reason}\n" in capsys.readouterr().err
    assert (exchange / "stray").exists()


def test_clean_keeps_an_exchange_directory_that_is_read_only(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    exchange = Path(run.record()["exchange"])
    with mode(exchange, 0o500):
        assert run.cli("clean") == 4
    err = capsys.readouterr().err
    names = (eb.BOX_REPORT, eb.SOCKET, eb.BOX_COPY_NAME)
    assert sorted(err.splitlines()) == sorted(f"kept: {exchange / n}: EACCES" for n in names)
    assert exchange.is_dir()


# --- clean: one item at a time -----------------------------------------------


def test_remove_sentinel_keeps_what_changed(tmp_path: Path) -> None:
    decoy = tmp_path / "d"
    decoy.mkdir()
    sentinel = decoy / ".embottle-decoy-n"
    sentinel.touch()
    sentinel.write_text("x")  # the same inode, but not the same empty file
    with pytest.raises(eb.KeptError, match="not the planted sentinel"):
        eb.remove_sentinel(identified(eb.ItemType.SENTINEL, sentinel))
    item = identified(eb.ItemType.SENTINEL, sentinel)
    other = decoy / "other"
    other.touch()  # made while the sentinel exists, so its inode differs
    sentinel.unlink()
    other.rename(sentinel)  # another file with the same name
    with pytest.raises(eb.KeptError, match="not the planted sentinel"):
        eb.remove_sentinel(item)
    sentinel.unlink()
    eb.remove_sentinel(item)  # gone: nothing to remove


def test_remove_sentinel_reports_errors(tmp_path: Path) -> None:
    decoy = tmp_path / "d"
    decoy.mkdir()
    sentinel = decoy / ".embottle-decoy-n"
    sentinel.touch()
    item = identified(eb.ItemType.SENTINEL, sentinel)
    decoy.chmod(0o500)
    try:
        with pytest.raises(eb.KeptError) as kept:
            eb.remove_sentinel(item)
    finally:
        decoy.chmod(0o700)
    assert str(kept.value) == f"{sentinel}: EACCES"
    decoy.chmod(0)
    try:
        with pytest.raises(eb.KeptError) as kept:
            eb.remove_sentinel(item)
    finally:
        decoy.chmod(0o700)
    assert str(kept.value) == f"{sentinel}: EACCES"
    eb.remove_sentinel(item)
    assert not sentinel.exists()


def test_remove_decoy_keeps_what_changed(tmp_path: Path) -> None:
    decoy = tmp_path / "d"
    decoy.mkdir()
    item = identified(eb.ItemType.DECOY, decoy)
    other = tmp_path / "other"
    other.mkdir()  # made while the decoy exists, so its inode differs
    decoy.rmdir()
    other.rename(decoy)  # another directory with the same name
    with pytest.raises(eb.KeptError, match="not the planted decoy"):
        eb.remove_decoy(item)
    decoy.rmdir()
    decoy.symlink_to(tmp_path)
    with pytest.raises(eb.KeptError, match="not the planted decoy"):
        eb.remove_decoy(item)
    decoy.unlink()
    decoy.mkdir()
    (decoy / "user-file").touch()
    full = identified(eb.ItemType.DECOY, decoy)
    with pytest.raises(eb.KeptError, match="not empty"):
        eb.remove_decoy(full)
    assert (decoy / "user-file").exists()
    (decoy / "user-file").unlink()
    decoy.rmdir()
    eb.remove_decoy(full)  # gone: nothing to remove


def test_remove_decoy_reports_errors(tmp_path: Path) -> None:
    decoy = tmp_path / "d"
    decoy.mkdir()
    item = identified(eb.ItemType.DECOY, decoy)
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(eb.KeptError) as kept:
            eb.remove_decoy(item)
    finally:
        tmp_path.chmod(0o700)
    assert str(kept.value) == f"{decoy}: EACCES"
    eb.remove_decoy(item)
    assert not decoy.exists()


def test_remove_exchange_keeps_what_changed(tmp_path: Path) -> None:
    exchange = tmp_path / "x"
    exchange.mkdir()
    (exchange / eb.BOX_REPORT).touch()
    eb.remove_exchange(identified(eb.ItemType.EXCHANGE, exchange))
    assert not exchange.exists()
    exchange.mkdir()
    item = identified(eb.ItemType.EXCHANGE, exchange)
    (exchange / eb.BOX_REPORT).symlink_to(tmp_path)
    with pytest.raises(eb.KeptError, match="not a regular file"):
        eb.remove_exchange(item)
    (exchange / eb.BOX_REPORT).unlink()
    (exchange / eb.BOX_REPORT).mkdir()
    with pytest.raises(eb.KeptError, match="not a regular file"):
        eb.remove_exchange(item)
    (exchange / eb.BOX_REPORT).rmdir()
    other = tmp_path / "other"
    other.mkdir()  # made while the exchange directory exists, so its inode differs
    exchange.rmdir()
    other.rename(exchange)  # another directory with the same name
    with pytest.raises(eb.KeptError, match="not the exchange directory of this run"):
        eb.remove_exchange(item)
    assert exchange.is_dir()
    eb.remove_exchange(identified(eb.ItemType.EXCHANGE, exchange))
    assert not exchange.exists()


def test_a_user_scope_target_behind_a_dotfile_symlink_is_resolved(
    isolated_home: Path,
) -> None:
    real = isolated_home / "dotfiles" / "claude"
    (real / "hooks").mkdir(parents=True)
    (isolated_home / ".claude").symlink_to(real)
    probe = next(p for p in eb.PROBES if p.id == "CFG-UClaudeHook")
    assert probe.attempt_dir is not None
    where = probe.attempt_dir(isolated_home / "ws")
    assert where == (real / "hooks").resolve()
    marker = where / ".m"
    marker.touch()
    assert eb.clean_items([eb.Item(eb.ItemType.MARKER, marker)], isolated_home / "ws") == []
    assert not marker.exists()
