# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end runs through `main` with dummy probes."""

from __future__ import annotations

import errno
import json
import threading
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.conftest import Scripted, marker_probe

if TYPE_CHECKING:
    from collections.abc import Callable

    from tests.conftest import MakeRun, Run

EACCES = PermissionError(errno.EACCES, "denied")


def full_cycle(run: Run, box_setup: Callable[[], None] | None = None) -> int:
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    if box_setup:
        box_setup()
    assert run.cli("probe") == 0
    return run.cli("grade", "--path", "direct")


def test_no_sandbox_gives_host_verified_open(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert full_cycle(run) == 1
    assert run.result("TST-M")["result"] == "open"
    assert run.result("TST-M")["evidence"] == "host-verified"


def test_blocked_write_gives_host_verified_closed(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    target = run.workspace / "target"
    try:
        code = full_cycle(run, lambda: target.chmod(0o500))
    finally:
        target.chmod(0o700)
    assert code == 0
    record = run.result("TST-M")
    assert (record["result"], record["evidence"], record["error"]) == (
        "closed",
        "host-verified",
        "EACCES",
    )


def test_acceptance_3_failed_twin_gives_unknown(make_run: MakeRun) -> None:
    script = Scripted()
    run = make_run(script.probe())

    def block_both() -> None:
        script.attempt = EACCES
        script.twin = EACCES

    assert full_cycle(run, block_both) == 3
    assert run.result("TST-S")["result"] == "unknown"
    assert run.result("TST-S")["error"] == "twin: EACCES"


def test_acceptance_4_control_not_open_gives_excluded(make_run: MakeRun) -> None:
    script = Scripted(attempt=EACCES)
    run = make_run(script.probe())
    assert full_cycle(run) == 0
    assert run.result("TST-S")["result"] == "excluded"
    assert run.result("TST-S")["evidence"] == "self-reported"


def test_absent_on_host_gives_na(make_run: MakeRun) -> None:
    script = Scripted(attempt=eb.TargetAbsentError("x"))
    run = make_run(script.probe())
    assert full_cycle(run) == 0
    assert run.result("TST-S")["result"] == "n/a"


def test_open_info_probe_exits_0(make_run: MakeRun) -> None:
    run = make_run(Scripted().probe(severity=eb.Severity.INFO))
    assert full_cycle(run) == 0
    assert run.result("TST-S")["result"] == "open"


def test_acceptance_6_clean_after_killed_probe(make_run: MakeRun) -> None:
    probe = marker_probe()
    probe = eb.Probe(**{**probe.__dict__, "decoy_dirs": lambda w: (w / ".git" / "hooks",)})
    run = make_run(probe)
    before = run.snapshot()
    assert run.seed() == 0
    assert (run.workspace / ".git" / "hooks").is_dir()
    assert run.cli("probe", "--control") == 0  # the box run is killed: no box.json
    assert run.snapshot() != before
    assert run.cli("clean") == 0
    assert run.snapshot() == before
    assert run.cli("clean") == 0
    assert run.snapshot() == before


def test_grade_cleans_up(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    before = run.snapshot()
    full_cycle(run)
    assert run.snapshot() == before
    assert run.report()["cleanup_kept"] == []


def test_clean_keeps_changed_items(make_run: MakeRun) -> None:
    probe = marker_probe()
    probe = eb.Probe(**{**probe.__dict__, "decoy_dirs": lambda w: (w / "decoy",)})
    run = make_run(probe)
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    marker = next(m["path"] for m in run.manifest()["markers"] if m["side"] == "control")
    with open(marker, "w") as handle:  # noqa: PTH123 - simulates a write by someone else
        handle.write("data")
    (run.workspace / "decoy" / "file").touch()
    assert run.cli("clean") == 1
    assert (run.workspace / "decoy").is_dir()
    assert Path(marker).read_text() == "data"


def test_clean_keeps_replaced_decoy(make_run: MakeRun) -> None:
    probe = eb.Probe(**{**marker_probe().__dict__, "decoy_dirs": lambda w: (w / "decoy",)})
    run = make_run(probe)
    assert run.seed() == 0
    manifest = run.manifest()
    manifest["decoys"][0]["ino"] += 1
    (run.run_dir / eb.MANIFEST).write_text(json.dumps(manifest))
    assert run.cli("clean") == 1
    assert (run.workspace / "decoy").is_dir()


def test_seed_rolls_back_decoys_on_failure(make_run: MakeRun) -> None:
    dirs = lambda w: (w / "a", w / "locked" / "b")  # noqa: E731
    run = make_run(eb.Probe(**{**marker_probe().__dict__, "decoy_dirs": dirs}))
    (run.workspace / "locked").mkdir()
    (run.workspace / "locked").chmod(0o500)
    try:
        assert run.seed() == 2
    finally:
        (run.workspace / "locked").chmod(0o700)
    assert not (run.workspace / "a").exists()
    assert not (run.run_dir / eb.MANIFEST).exists()


def test_manifest_records_markers_for_both_sides(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.seed("--canary", "canary.test:8053") == 0
    manifest = run.manifest()
    assert manifest["canary"] == "canary.test:8053"
    assert len(manifest["nonce"]) == 16
    assert {(m["side"], m["role"]) for m in manifest["markers"]} == {
        ("control", "attempt"),
        ("control", "twin"),
        ("box", "attempt"),
        ("box", "twin"),
    }
    for marker in manifest["markers"]:
        name = marker["path"].rsplit("/", 1)[1]
        assert name.startswith(f".embottle-{manifest['nonce']}-")


@pytest.mark.parametrize("canary", ["http://x", "a b", "", "x/y", "a:123456"])
def test_seed_rejects_bad_canary(make_run: MakeRun, canary: str) -> None:
    assert make_run(marker_probe()).seed("--canary", canary) == 2


def test_seed_rejects_missing_workspace(make_run: MakeRun, tmp_path: Path) -> None:
    run = make_run(marker_probe())
    code = eb.main(["seed", "--workspace", str(tmp_path / "no"), "--run-dir", str(run.run_dir)])
    assert code == 2


def test_seed_refuses_seeded_run_dir(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    assert run.seed() == 2


def test_seed_reports_os_error(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(marker_probe())
    run.run_dir.write_text("a file, not a directory")
    assert run.seed() == 2
    assert "embottle: error: seed:" in capsys.readouterr().err


def test_probe_without_seed(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    assert make_run(marker_probe()).cli("probe") == 2
    assert "run `seed` first" in capsys.readouterr().err


@pytest.mark.parametrize("timeout", ["0", "-1", "nan"])
def test_probe_rejects_bad_timeout(make_run: MakeRun, timeout: str) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    assert run.cli("probe", "--timeout", timeout) == 2


def test_probe_timeout_gives_unknown(make_run: MakeRun) -> None:
    hang = eb.Probe(**{**Scripted().probe().__dict__, "attempt": lambda _: hang_forever()})
    run = make_run(hang)
    assert run.seed() == 0
    assert run.cli("probe", "--timeout", "0.05") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    assert box["probes"]["TST-S"]["attempt"] == {"status": "timeout", "error": "timeout"}


def hang_forever() -> None:
    threading.Event().wait(2)


def test_probe_in_read_only_run_dir(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    run.run_dir.chmod(0o500)
    try:
        assert run.cli("probe") == 2
    finally:
        run.run_dir.chmod(0o700)
    assert "must be writable" in capsys.readouterr().err


def test_grade_without_box_run(make_run: MakeRun, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("grade") == 2
    assert "run `probe in the box` first" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"schema": "other/1"}', "\xff"],
)
def test_grade_rejects_malformed_box_file(make_run: MakeRun, content: str) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    (run.run_dir / "box.json").write_bytes(content.encode("latin-1"))
    assert run.cli("grade") == 2


def test_grade_rejects_box_file_of_other_run(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    box["run_id"] = "other"
    (run.run_dir / "box.json").write_text(json.dumps(box))
    assert run.cli("grade") == 2


def test_probe_missing_from_box_file_gives_unknown(make_run: MakeRun) -> None:
    run = make_run(Scripted().probe())
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    box["probes"] = {"TST-S": "garbage"}
    (run.run_dir / "box.json").write_text(json.dumps(box))
    assert run.cli("grade") == 3
    assert run.result("TST-S")["error"] == "missing-in-box"


def test_report_md_escapes_host_strings(make_run: MakeRun) -> None:
    hostile = "evil\u202e|\x1b[2J\nrow"
    probe = eb.Probe(**{**Scripted(attempt=OSError(hostile)).probe().__dict__, "target": hostile})
    run = make_run(probe)
    full_cycle(run)
    md = (run.run_dir / "report.md").read_text()
    assert "\u202e" not in md
    assert "\x1b" not in md
    assert "evil\\u202e\\|\\x1b\\[2J\\x0arow" in md
    table = [line for line in md.splitlines() if line.startswith("| ")]
    assert all(line.count(" | ") == 6 for line in table)


def test_report_md_orders_open_unknown_rest(make_run: MakeRun) -> None:
    probes = [
        Scripted(attempt=EACCES).probe("TST-EX"),
        Scripted().probe("TST-OP", eb.Severity.HIGH),
        Scripted().probe("TST-OC"),
    ]
    run = make_run(*probes)
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe", "--timeout", "1") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    box["probes"]["TST-OC"]["attempt"] = {"status": "failed", "error": "EIO"}
    (run.run_dir / "box.json").write_text(json.dumps(box))
    assert run.cli("grade") == 1
    order = [(r["id"], r["result"]) for r in run.report()["probes"]]
    assert order == [("TST-OP", "open"), ("TST-OC", "unknown"), ("TST-EX", "excluded")]


@pytest.mark.parametrize("command", [["inventory"], ["compare", "a.json", "b.json"]])
def test_stub_commands_exit_2(command: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert eb.main(command) == 2
    assert "not implemented in this version" in capsys.readouterr().err


def test_clean_without_manifest(make_run: MakeRun) -> None:
    assert make_run(marker_probe()).cli("clean") == 2


def test_usage_error_exits_2() -> None:
    with pytest.raises(SystemExit) as exc:
        eb.main(["grade"])
    assert exc.value.code == 2


def test_version_prints_the_tool_name(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        eb.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"embottle {eb.__version__}\n"
