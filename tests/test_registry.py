# SPDX-License-Identifier: AGPL-3.0-or-later
"""The probe registry `eb.PROBES` (SPEC.md section 7): P1 CFG, P2 DEF, P4 EGR, P5 SCK."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import TYPE_CHECKING

import embottle as eb
from tests.conftest import fork_launcher, snapshot
from tests.test_box import service

if TYPE_CHECKING:
    import pytest

    from tests.conftest import MakeRun


def results(cwd: Path) -> dict[str, tuple[str, str | None]]:
    """Return probe ID -> (result, reason) from the JSON report in `cwd`."""
    (path,) = cwd.glob("embottle-*.json")
    return {r["id"]: (r["result"], r["reason"]) for r in json.loads(path.read_text())["probes"]}


def test_the_registry_is_valid_and_has_the_four_groups() -> None:
    eb.check_registry(eb.PROBES)
    assert {p.id.split("-")[0] for p in eb.PROBES} == {"CFG", "DEF", "EGR", "SCK"}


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
