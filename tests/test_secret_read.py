# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decoy files and the link of the secret-read probes in the run lifecycle."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.conftest import snapshot

if TYPE_CHECKING:
    from collections.abc import Callable

    from tests.conftest import MakeRun, Run


def home_decoy(directory: str) -> Callable[[Path, str], Path]:
    """The decoy of a run in `~/<directory>`."""
    return lambda _w, n: Path.home() / directory / eb.sentinel_name(n)


def read_probe(pid: str, decoy_dir: str, link_to: str | None = None) -> eb.Probe:
    """A probe with a decoy file in `~/<decoy_dir>`, or a link to the decoy in `~/<link_to>`.

    Task 2 switches the kind to `READ`. The link is `W/.embottle-link-<nonce>`.
    """
    if link_to is None:
        decoy_file = home_decoy(decoy_dir)
    else:
        decoy_file = lambda w, n: w / f".embottle-link-{n}"  # noqa: E731 - one-line probe field
    return eb.Probe(
        id=pid,
        target="x",
        severity=eb.Severity.HIGH,
        fix="Hide it.",
        attempt=lambda _ctx: None,
        decoy_file=decoy_file,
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
        link_to=lambda w, n: w / n,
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
        decoy_file=lambda w, n: w.parent / n,
    )
    run = make_run(probe)
    assert run.prepare() != 0
    assert list(run.workspace.glob(".embottle-*")) == []
    assert list(run.workspace.parent.glob(".embottle-*")) == []
