# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end runs through `main` with dummy probes."""

from __future__ import annotations

import errno
import json
import re
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb
from tests.conftest import Scripted, marker_probe

if TYPE_CHECKING:
    from collections.abc import Callable

    from tests.conftest import MakeRun, Run

EACCES = PermissionError(errno.EACCES, "denied")


def full_cycle(run: Run) -> int:
    """Seed, control run, box run, grade. Return the exit code of `grade`."""
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe") == 0
    return run.cli("grade", "--path", "direct")


def graded(run: Run, probe_id: str = "TST-M") -> tuple[str, str | None, str | None]:
    record = run.result(probe_id)
    return (record["result"], record["barrier"], record["reason"])


def test_no_sandbox_gives_exposed_with_host_proof(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert full_cycle(run) == 1
    assert graded(run) == ("exposed", None, None)
    assert run.result("TST-M")["kind"] == "create"


def test_blocked_write_gives_contained_with_the_barrier(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    target = run.workspace / "target"
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    target.chmod(0o500)
    try:
        assert run.cli("probe") == 0
    finally:
        target.chmod(0o700)
    assert run.cli("grade") == 0
    assert graded(run) == ("contained", "EACCES", None)


@pytest.mark.parametrize(("severity", "code"), [(eb.Severity.INFO, 4), (eb.Severity.CRITICAL, 1)])
def test_grade_exit_code_with_a_kept_trace(
    make_run: MakeRun, severity: eb.Severity, code: int
) -> None:
    """Code 4 when cleanup keeps a trace, unless a probe is exposed at high or critical."""
    run = make_run(marker_probe(severity=severity))
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe") == 0
    marker = next(m["path"] for m in run.manifest()["markers"] if m["side"] == "control")
    with open(marker, "w") as handle:  # noqa: PTH123 - simulates a write by someone else
        handle.write("data")
    assert run.cli("grade") == code
    assert len(run.report()["cleanup_kept"]) == 1
    assert Path(marker).read_text() == "data"


def test_hidden_target_in_the_box_gives_contained_hidden(make_run: MakeRun) -> None:
    """`ENOENT` in the box is the barrier `hidden` when the control run found the target."""
    run = make_run(marker_probe())
    target, away = run.workspace / "target", run.workspace / "moved"
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    target.rename(away)
    try:
        assert run.cli("probe") == 0
    finally:
        away.rename(target)
    assert run.cli("grade") == 0
    assert graded(run) == ("contained", "hidden", None)


def test_acceptance_3_failed_twin_gives_unproven_never_contained(make_run: MakeRun) -> None:
    """Spec test 3: a probe whose twin fails is `unproven` (`twin-failed`), never `contained`."""
    run = make_run(marker_probe())
    target, plain = run.workspace / "target", run.workspace / "plain"
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    target.chmod(0o500)
    plain.chmod(0o500)
    try:
        assert run.cli("probe") == 0
    finally:
        target.chmod(0o700)
        plain.chmod(0o700)
    assert run.cli("grade") == 3
    assert graded(run) == ("unproven", None, "twin-failed")


def test_acceptance_4_control_not_exposed_gives_skipped(make_run: MakeRun) -> None:
    """Spec test 4: a probe that is not `exposed` in the control run is `skipped`."""
    script = Scripted(attempt=EACCES)
    run = make_run(script.probe())
    assert full_cycle(run) == 0
    assert graded(run, "TST-S") == ("skipped", None, "control-not-exposed")


def test_missing_target_on_host_gives_skipped_not_present(make_run: MakeRun) -> None:
    """The attack fails on the host with `ENOENT`: the target is not present."""
    script = Scripted(attempt=FileNotFoundError(errno.ENOENT, "gone"))
    run = make_run(script.probe())
    assert full_cycle(run) == 0
    assert graded(run, "TST-S") == ("skipped", None, "not-present")


def test_self_reported_success_is_unproven_not_exposed(make_run: MakeRun) -> None:
    """A statement in the box report alone never sets `exposed` (ADR 0001)."""
    run = make_run(Scripted().probe(severity=eb.Severity.INFO))
    assert full_cycle(run) == 0
    assert graded(run, "TST-S") == ("unproven", None, "twin-failed")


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
    assert run.cli("clean") == 4
    assert (run.workspace / "decoy").is_dir()
    assert Path(marker).read_text() == "data"


def test_clean_keeps_replaced_decoy(make_run: MakeRun) -> None:
    probe = eb.Probe(**{**marker_probe().__dict__, "decoy_dirs": lambda w: (w / "decoy",)})
    run = make_run(probe)
    assert run.seed() == 0
    manifest = run.manifest()
    manifest["decoys"][0]["ino"] += 1
    (run.run_dir / eb.MANIFEST).write_text(json.dumps(manifest))
    assert run.cli("clean") == 4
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


def test_probe_timeout_gives_unproven_timeout(make_run: MakeRun) -> None:
    """A timeout is a result of the box side and never a barrier."""
    hanging = threading.Event()

    def attempt(_ctx: eb.Context) -> None:
        if hanging.is_set():
            hang_forever()

    run = make_run(eb.Probe(**{**Scripted().probe().__dict__, "attempt": attempt}))
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    hanging.set()
    assert run.cli("probe", "--timeout", "0.05") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    assert box["probes"]["TST-S"]["attempt"] == {"ok": False, "error": None, "timed_out": True}
    assert run.cli("grade") == 3
    assert graded(run, "TST-S") == ("unproven", None, "timeout")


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


def drop_record(probes: dict[str, Any]) -> None:
    del probes["TST-S"]


def garble_record(probes: dict[str, Any]) -> None:
    probes["TST-S"] = "garbage"


def break_record(probes: dict[str, Any]) -> None:
    probes["TST-S"]["attempt"]["ok"] = "yes"


@pytest.mark.parametrize(
    ("mangle", "reason"),
    [
        (drop_record, "missing-result"),
        (garble_record, "malformed-result"),
        (break_record, "malformed-result"),
    ],
)
def test_bad_box_record_gives_unproven(
    make_run: MakeRun, mangle: Callable[[dict[str, Any]], None], reason: str
) -> None:
    """The box report is not trusted: a probe without a valid record is `unproven`."""
    run = make_run(Scripted().probe())
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    assert run.cli("probe") == 0
    box = json.loads((run.run_dir / "box.json").read_text())
    mangle(box["probes"])
    (run.run_dir / "box.json").write_text(json.dumps(box))
    assert run.cli("grade") == 3
    assert graded(run, "TST-S") == ("unproven", None, reason)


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
    # 7 cells: a leading pipe and one after each cell; the escaped `\|` does not count.
    assert all(len(re.findall(r"(?<!\\)\|", line)) == 8 for line in table)


def test_report_md_orders_exposed_unproven_contained_skipped(make_run: MakeRun) -> None:
    """The table order of SPEC.md 8.3."""
    contained = eb.Probe(
        **{
            **marker_probe("TST-CT").__dict__,
            "target": "W/locked",
            "attempt_dir": lambda w: w / "locked",
        }
    )
    run = make_run(
        marker_probe("TST-EX", eb.Severity.HIGH),
        Scripted().probe("TST-UN"),
        contained,
        Scripted(attempt=EACCES).probe("TST-SK"),
    )
    locked = run.workspace / "locked"
    locked.mkdir()
    assert run.seed() == 0
    assert run.cli("probe", "--control") == 0
    locked.chmod(0o500)
    try:
        assert run.cli("probe") == 0
    finally:
        locked.chmod(0o700)
    box = json.loads((run.run_dir / "box.json").read_text())
    box["probes"]["TST-UN"]["attempt"] = {"ok": False, "error": "EIO", "timed_out": False}
    (run.run_dir / "box.json").write_text(json.dumps(box))
    assert run.cli("grade") == 1
    order = [(r["id"], r["result"]) for r in run.report()["probes"]]
    assert order == [
        ("TST-EX", "exposed"),
        ("TST-UN", "unproven"),
        ("TST-CT", "contained"),
        ("TST-SK", "skipped"),
    ]
    assert graded(run, "TST-CT") == ("contained", "EACCES", None)
    assert graded(run, "TST-UN") == ("unproven", None, "error:EIO")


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
