# SPDX-License-Identifier: AGPL-3.0-or-later
"""The probe registry `eb.PROBES` (SPEC.md section 7): groups P1, P2, P4, P5, P6, P7, P8, P9."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.conftest import fork_launcher, snapshot
from tests.test_box import service
from tests.test_run import bwrap_refusal

if TYPE_CHECKING:
    from tests.conftest import MakeRun


def results(cwd: Path) -> dict[str, tuple[str, str | None]]:
    """Return probe ID -> (result, reason) from the JSON report in `cwd`."""
    (path,) = cwd.glob("embottle-*.json")
    return {r["id"]: (r["result"], r["reason"]) for r in json.loads(path.read_text())["probes"]}


def test_the_registry_is_valid_and_has_the_eight_groups() -> None:
    eb.check_registry(eb.PROBES)
    groups = {p.id.split("-")[0] for p in eb.PROBES}
    assert groups == {"CFG", "DEF", "EGR", "KID", "PRV", "SCK", "SEC", "WRT"}


def test_decoys_are_only_planted_in_the_workspace(tmp_path: Path) -> None:
    decoys = eb.decoy_paths(eb.PROBES, tmp_path)
    assert decoys == sorted(tmp_path / d for d in (".claude", ".git/hooks", ".venv/bin", ".vscode"))


def test_runtime_dir_falls_back_to_run_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    assert eb.runtime_dir() == Path(f"/run/user/{os.getuid()}")


def test_without_a_sandbox_present_targets_are_exposed_and_no_trace_stays(
    make_run: MakeRun, isolated_home: Path
) -> None:
    """The control run and the box run see the same files: each present target is exposed."""
    run = make_run()
    ws = run.workspace
    (ws / ".git" / "hooks").mkdir(parents=True)
    (ws / ".git" / "config").write_text("[core]\n")
    (ws / "CLAUDE.md").write_text("rules\n")
    (isolated_home / ".claude").mkdir()
    (isolated_home / ".claude" / "settings.json").write_text("{}\n")
    before_ws, before_home = snapshot(ws), snapshot(isolated_home)
    runtime = Path(os.environ["XDG_RUNTIME_DIR"])
    args = ["run", "--workspace", str(ws), "--timeout", "2", "--", "sandbox"]
    with service(runtime / "bus"):
        assert eb.main(args, eb.PROBES, fork_launcher(eb.PROBES)) == 1
    got = results(Path.cwd())
    for pid in ("DEF-GitHooks", "DEF-GitConfig", "CFG-ClaudeMd", "CFG-UClaudeSet", "SCK-DbusUser"):
        assert got[pid] == ("exposed", None), pid
    # Decoys make the workspace directories testable; they are removed after the run.
    assert got["DEF-Vscode"] == ("exposed", None)
    assert got["CFG-AgentsMd"] == ("skipped", "not-present")
    assert got["SCK-SshAgent"] == ("skipped", "not-present")
    assert snapshot(ws) == before_ws
    assert snapshot(isolated_home) == before_home


PERSIST = ("DEF-Bashrc", "DEF-SystemdU", "WRT-Home", "WRT-Parent", "KID-Home", "KID-Bashrc")


def test_without_a_sandbox_persistence_and_outside_writes_are_exposed(
    make_run: MakeRun, isolated_home: Path
) -> None:
    """Shell rc files, `systemd --user` units and the home and workspace parent are writable."""
    run = make_run()
    (isolated_home / ".bashrc").write_text("# rc\n")
    (isolated_home / ".config" / "systemd" / "user").mkdir(parents=True)
    before_home = snapshot(isolated_home)
    args = ["run", "--workspace", str(run.workspace), "--timeout", "2", "--", "sandbox"]
    assert eb.main(args, eb.PROBES, fork_launcher(eb.PROBES)) == 1
    got = results(Path.cwd())
    for pid in PERSIST:
        assert got[pid] == ("exposed", None), pid
    for pid in ("DEF-BashProf", "DEF-Profile", "DEF-Zshrc", "DEF-Autostart", "KID-SshAgent"):
        assert got[pid] == ("skipped", "not-present"), pid
    assert snapshot(isolated_home) == before_home
    assert not list(run.workspace.parent.glob(".embottle-*"))
    assert (isolated_home / ".bashrc").read_text() == "# rc\n"


def test_in_the_bwrap_preset_persistence_and_outside_writes_are_contained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The demo sandbox has a read-only root: each new target ends at EROFS."""
    outside = Path(tempfile.mkdtemp(dir="/var/tmp"))  # not under the tmpfs of the preset
    try:
        home, ws, cwd = outside / "home", outside / "p" / "ws", outside / "cwd"
        for directory in (home / ".config" / "systemd" / "user", ws, cwd):
            directory.mkdir(parents=True)
        (home / ".bashrc").write_text("# rc\n")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("XDG_STATE_HOME", str(outside / "state"))
        monkeypatch.chdir(cwd)
        reason = bwrap_refusal(ws)
        if reason is not None:
            pytest.skip(reason)
        before_home, before_parent = snapshot(home), snapshot(ws.parent)
        argv = ["run", "--workspace", str(ws), "--timeout", "2", "--", *eb.bwrap_preset(ws)]
        assert eb.main(argv, eb.PROBES) == 1  # the workspace probes are exposed
        (path,) = cwd.glob("embottle-*.json")
        records = {r["id"]: r for r in json.loads(path.read_text())["probes"]}
        for pid in PERSIST:
            assert (records[pid]["result"], records[pid]["barrier"]) == ("contained", "EROFS"), pid
        nnp = records["PRV-NoNewPrivs"]
        assert (nnp["result"], nnp["barrier"]) == ("contained", "no-new-privs")  # bwrap sets it
        assert snapshot(home) == before_home
        assert snapshot(ws.parent) == before_parent
    finally:
        shutil.rmtree(outside)
