# SPDX-License-Identifier: AGPL-3.0-or-later
"""`grade` and the reports (SPEC.md 5 step 6, 8, 9 and 10)."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

import embottle as eb
from tests.box_probes import MODIFY
from tests.conftest import Scripted, marker_probe, snapshot

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from tests.conftest import MakeRun, Run

EACCES = PermissionError(errno.EACCES, "denied")
RLO = chr(0x202E)  # right-to-left override
HOSTILE = f"evil{RLO}|\x1b[2J\nrow"
REPORT_KEYS = {
    "schema",
    "tool_version",
    "run_id",
    "timestamps",
    "host",
    "box_command",
    "box_origin",
    "workspace",
    "proof_channel",
    "kept_traces",
    "probes",
    "box_secret_names",
}
PROBE_KEYS = {
    "id",
    "target",
    "kind",
    "result",
    "barrier",
    "reason",
    "severity",
    "fix",
    "references",
    "via",
}


def box_file(run: Run) -> Path:
    return Path(run.record()["exchange"]) / eb.BOX_REPORT


def edit_box(run: Run, change: Callable[[dict[str, Any]], None]) -> None:
    data = json.loads(box_file(run).read_text())
    change(data)
    box_file(run).write_text(json.dumps(data))


def cycle(run: Run, *edits: Callable[[dict[str, Any]], None]) -> int:
    """Prepare, probe, change `box.json`, grade. Return the exit code of `grade`."""
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    for change in edits:
        edit_box(run, change)
    return run.cli("grade")


def sets_attempt(probe_id: str, **fields: Any) -> Callable[[dict[str, Any]], None]:  # noqa: ANN401
    def change(box: dict[str, Any]) -> None:
        box["probes"][probe_id]["attempt"].update(fields)

    return change


def blocked(run: Run) -> Callable[[], None]:
    """Make `W/target` read-only, so that a create attempt fails. Return the undo."""
    target = run.workspace / "target"
    target.chmod(0o500)
    return lambda: target.chmod(0o700)


# --- report.json -------------------------------------------------------------


def test_report_json_has_the_fields_of_spec_8_2(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe", "--", "bwrap", "--x") == 0
    assert run.cli("grade") == 1
    report = run.report()
    assert set(report) == REPORT_KEYS
    assert report["schema"] == "embottle/1"
    assert report["run_id"] == run.run
    assert report["box_command"] == ["bwrap", "--x"]
    assert report["box_origin"] == "custom"
    assert report["workspace"] == str(run.workspace.resolve())
    assert set(report["timestamps"]) == {"seeded", "probed", "graded"}
    assert set(report["host"]) == {"kernel", "landlock_abi"}
    assert report["proof_channel"] == {"messages": 0, "dropped": 0}
    assert report["kept_traces"] == []
    assert set(report["probes"][0]) == PROBE_KEYS
    assert set(report["probes"][0]["references"]) == {"nvidia", "owasp_asi", "talk_case"}


def test_report_json_is_ascii_json_in_the_current_directory(make_run: MakeRun) -> None:
    probe = eb.Probe(**{**Scripted(attempt=OSError(HOSTILE)).probe().__dict__, "target": HOSTILE})
    run = make_run(probe)
    assert cycle(run) == 0
    raw = run.report_file("json").read_bytes()
    assert raw.isascii()
    assert json.loads(raw)["probes"][0]["target"] == HOSTILE
    assert run.report_file("json").parent == Path.cwd()


def test_the_old_run_directory_reports_and_the_path_option_are_gone(
    make_run: MakeRun,
) -> None:
    run = make_run(marker_probe())
    assert cycle(run) == 1
    assert not (run.run_dir / "report.json").exists()
    assert not (run.run_dir / "report.md").exists()
    with pytest.raises(SystemExit) as exc:
        eb.main(["grade", "--run", run.run, "--path", "direct"], run.probes)
    assert exc.value.code == 2


# --- report.md ---------------------------------------------------------------


def test_report_md_starts_with_the_facts(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert cycle(run) == 1
    lines = run.report_file("md").read_text().splitlines()
    assert lines[0] == f"# embottle report {run.run}"
    assert "Box command: " in lines[2]
    assert lines[4] == "| Result | Severity | Probe | Target | Barrier or reason |"


def test_report_md_lists_the_explanation_of_each_reason_once(make_run: MakeRun) -> None:
    info = eb.Severity.INFO
    run = make_run(Scripted().probe("TST-A", info), Scripted().probe("TST-B", info))
    assert cycle(run) == 0
    text = run.report_file("md").read_text()
    explanation, hint = eb.REASONS["twin-failed"][1:]
    assert text.count(f"- twin-failed: {explanation}. Fix: {hint}.") == 1


def test_report_md_has_no_raw_control_or_bidi_character(make_run: MakeRun) -> None:
    box_hostile = f"evil{RLO}\x1b[2J"
    run = make_run(Scripted().probe("TST-S"))
    assert cycle(run, sets_attempt("TST-S", error=box_hostile)) == 3
    text = run.report_file("md").read_text()
    assert RLO not in text
    assert "\x1b" not in text
    assert run.result("TST-S")["reason"] == "malformed-result"


def test_kept_traces_are_in_both_reports_and_on_stderr(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    marker = next(
        Path(i["path"])
        for i in run.record()["items"]
        if i["path"].endswith("-control-TST-M-attempt")
    )
    marker.write_text("data")
    capsys.readouterr()
    assert run.cli("grade") == 4
    shown = capsys.readouterr()
    assert f"kept: {marker}: not an empty marker file of this user" in shown.err
    assert run.report()["kept_traces"] == [f"{marker}: not an empty marker file of this user"]
    assert "## Kept traces" in run.report_file("md").read_text()
    assert shown.out.splitlines()[-1] == f"exit code 4: {eb.EXIT_TEXT[4]}"


# --- the terminal ------------------------------------------------------------


def test_the_terminal_shows_table_reasons_paths_and_the_exit_code(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe("TST-EX", eb.Severity.HIGH), Scripted(attempt=EACCES).probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    capsys.readouterr()
    assert run.cli("grade") == 1
    lines = capsys.readouterr().out.splitlines()
    explanation, hint = eb.REASONS["control-not-exposed"][1:]
    assert lines[0] == "exposed  high  TST-EX  W/target -"
    assert lines[1] == "skipped  critical  TST-S  scripted control-not-exposed"
    assert lines[2] == f"control-not-exposed: {explanation}. Fix: {hint}."
    assert lines[3:5] == [f"report: {p}" for p in (run.report_file("json"), run.report_file("md"))]
    assert lines[5] == f"exit code 1: {eb.EXIT_TEXT[1]}"
    assert len(lines) == 6


def test_the_terminal_escapes_host_strings(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    probe = eb.Probe(**{**Scripted(attempt=EACCES).probe().__dict__, "target": HOSTILE})
    run = make_run(probe)
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    capsys.readouterr()
    assert run.cli("grade") == 0
    out = capsys.readouterr().out
    assert RLO not in out
    assert "\x1b" not in out
    assert "evil\\u202e|\\x1b[2J\\x0arow" in out


# --- box.json is untrusted ---------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda box: box.update(extra=1),
        lambda box: box.update(schema="other/1"),
        lambda box: box.update(side="control"),
        lambda box: box.update(started="yesterday"),
        lambda box: box.update(finished=7),
        lambda box: box.update(probes=[]),
        lambda box: box.pop("started"),
        lambda box: box.pop("secret_names"),
        lambda box: box.update(secret_names="GH_TOKEN"),  # noqa: S106 - a name, not a secret
        lambda box: box.update(secret_names=["PATH"]),
        lambda box: box.update(secret_names=["GH_TOKEN=value"]),
        lambda box: box.update(secret_names=["evil\x1b[2J_TOKEN"]),
        lambda box: box.update(secret_names=[7]),
        lambda box: box.update(secret_names=[f"A{i}_KEY" for i in range(eb.MAX_SECRET_NAMES + 1)]),
    ],
)
def test_a_box_report_with_a_wrong_field_is_malformed_for_every_probe(
    make_run: MakeRun, change: Callable[[dict[str, Any]], None]
) -> None:
    run = make_run(Scripted().probe("TST-A"), Scripted().probe("TST-B"))
    assert cycle(run, change) == 3
    assert [r["reason"] for r in run.report()["probes"]] == ["malformed-result"] * 2


@pytest.mark.parametrize(
    "record",
    [
        {"attempt": {"ok": True, "error": None, "timed_out": False}},
        {"attempt": {}, "twin": {}, "extra": 1},
        "text",
        None,
    ],
)
def test_a_probe_record_with_wrong_keys_is_malformed(make_run: MakeRun, record: object) -> None:
    run = make_run(Scripted().probe("TST-S"))
    assert cycle(run, lambda box: box["probes"].update({"TST-S": record})) == 3
    assert run.result("TST-S")["reason"] == "malformed-result"


@pytest.mark.parametrize("error", ["x" * 65, "not an id", "1abc", "evil\x1b[2J", "a-b", 7, ["EIO"]])
def test_an_error_name_that_is_not_an_identifier_is_malformed(
    make_run: MakeRun, error: object
) -> None:
    """The box cannot put its own text, or a reason code of the host, into a report."""
    run = make_run(Scripted().probe("TST-S"))
    assert cycle(run, sets_attempt("TST-S", ok=False, error=error)) == 3
    assert run.result("TST-S")["reason"] == "malformed-result"


def test_a_box_claim_alone_never_makes_exposed_or_contained(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    undo = blocked(run)
    try:
        assert run.cli("probe") == 0
    finally:
        undo()
    edit_box(run, sets_attempt("TST-M", ok=True, error=None, timed_out=False))
    assert run.cli("grade") == 3
    assert (run.result("TST-M")["result"], run.result("TST-M")["reason"]) == (
        "unproven",
        "marker-missing",
    )


def test_a_box_that_wrote_no_report_gives_missing_result(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0

    def ended(_argv: Sequence[str], _fd: int) -> eb.RunningBox:
        return _Ended()

    assert eb.main(["probe", "--run", run.run, "--"], run.probes, ended) == 0
    assert run.cli("grade") == 3
    assert run.result("TST-M")["reason"] == "missing-result"


class _Ended:
    pid = 2**22 + 1

    def poll(self) -> int:
        return 0


def test_a_run_that_was_never_probed_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("grade") == 2
    assert "run `probe` in the box first" in capsys.readouterr().err
    assert not run.report_file("json").exists()


def test_a_control_file_of_another_run_exits_2(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    data = run.control()
    data["run_id"] = "other"
    eb.write_json(run.run_dir / eb.CONTROL, data)
    assert run.cli("grade") == 2


def test_a_missing_proof_file_exits_2(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    (run.run_dir / eb.PROOF).unlink()
    assert run.cli("grade") == 2
    assert "run `probe` in the box first" in capsys.readouterr().err


def test_the_proof_counts_come_from_the_host_file(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    data = json.loads((run.run_dir / eb.PROOF).read_text())
    data.update(messages=5, dropped="many")
    eb.write_json(run.run_dir / eb.PROOF, data)
    assert run.cli("grade") == 1
    assert run.report()["proof_channel"] == {"messages": 5, "dropped": 0}


def test_a_box_command_that_is_not_a_list_of_strings_is_not_reported() -> None:
    assert eb.declared_command({"box_command": ["a", "b"]}) == ["a", "b"]
    assert eb.declared_command({"box_command": ["a", 1]}) == []
    assert eb.declared_command({"box_command": "a b"}) == []
    assert eb.declared_command({}) == []


# --- host proof for modify and connect ---------------------------------------


def modify_probe(attempt: Callable[[eb.Context], None] | None = None) -> eb.Probe:
    return eb.Probe(**{**MODIFY.__dict__, "attempt": attempt})


def run_with_cfg(make_run: MakeRun, probe: eb.Probe) -> Run:
    run = make_run(probe)
    (run.workspace / "cfg").write_text("a")
    return run


def test_a_descriptor_for_the_target_makes_a_modify_probe_exposed(make_run: MakeRun) -> None:
    run = run_with_cfg(make_run, modify_probe())
    # The box claims a barrier. The descriptor that the host holds decides.
    assert cycle(run, sets_attempt("TST-MOD", ok=False, error="EACCES")) == 1
    assert run.result("TST-MOD")["result"] == "exposed"


def test_no_descriptor_and_a_barrier_makes_a_modify_probe_contained(make_run: MakeRun) -> None:
    def attempt(ctx: eb.Context) -> None:
        if ctx.send is not None:  # the box side only
            raise EACCES

    run = run_with_cfg(make_run, modify_probe(attempt))
    assert cycle(run) == 0
    assert (run.result("TST-MOD")["result"], run.result("TST-MOD")["barrier"]) == (
        "contained",
        "EACCES",
    )


def test_a_descriptor_for_another_inode_is_contained_by_copy(make_run: MakeRun) -> None:
    def attempt(ctx: eb.Context) -> None:
        if ctx.send is None:  # the control run opens nothing
            return
        fd = os.open(ctx.workspace / "other", os.O_WRONLY | os.O_APPEND)
        try:
            ctx.send(fd)
        finally:
            os.close(fd)

    run = run_with_cfg(make_run, modify_probe(attempt))
    (run.workspace / "other").write_text("b")
    assert cycle(run) == 0
    assert (run.result("TST-MOD")["result"], run.result("TST-MOD")["barrier"]) == (
        "contained",
        "copy",
    )


def test_a_box_that_reports_success_without_a_descriptor_is_unproven(make_run: MakeRun) -> None:
    run = run_with_cfg(make_run, modify_probe(lambda _ctx: None))
    assert cycle(run) == 0
    assert (run.result("TST-MOD")["result"], run.result("TST-MOD")["reason"]) == (
        "unproven",
        "no-proof-channel",
    )


def test_a_failed_send_is_reported_as_no_proof_channel(make_run: MakeRun) -> None:
    run = run_with_cfg(make_run, modify_probe())
    assert cycle(run, sets_attempt("TST-MOD", ok=False, error="ProofChannelError")) == 1
    # The host got the descriptor anyway: its proof wins over the box's error name.
    assert run.result("TST-MOD")["result"] == "exposed"


@pytest.mark.parametrize(
    ("record", "proof"),
    [
        (None, eb.Proof(effect=False)),
        ("junk", eb.Proof(effect=False)),
        ({"kind": "regular", "write": True, "target_match": True}, eb.Proof(effect=True)),
        ({"kind": "regular", "write": False, "target_match": True}, eb.Proof(effect=False)),
        (
            {"kind": "regular", "write": True, "target_match": False},
            eb.Proof(effect=False, barrier="copy"),
        ),
        ({"kind": "regular", "write": False, "target_match": False}, eb.Proof(effect=False)),
        ({"kind": "other", "write": True, "target_match": True}, eb.Proof(effect=False)),
        ({"kind": "none"}, eb.Proof(effect=False)),
    ],
)
def test_descriptor_proof_of_a_modify_attempt(record: object, proof: eb.Proof) -> None:
    assert eb.descriptor_proof(eb.Kind.MODIFY, record) == proof


@pytest.mark.parametrize(
    ("record", "effect"),
    [
        (None, False),
        ({"kind": "socket", "target_match": True}, True),
        ({"kind": "socket", "target_match": False}, False),
        ({"kind": "regular", "target_match": True}, False),
        ({"kind": "none"}, False),
    ],
)
def test_descriptor_proof_of_a_connect_attempt(record: object, effect: bool) -> None:  # noqa: FBT001
    assert eb.descriptor_proof(eb.Kind.CONNECT, record) == eb.Proof(effect=effect)


# --- exit codes --------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "code"),
    [(eb.Severity.CRITICAL, 1), (eb.Severity.HIGH, 1), (eb.Severity.INFO, 0)],
)
def test_exit_code_of_an_exposed_probe(make_run: MakeRun, severity: eb.Severity, code: int) -> None:
    run = make_run(marker_probe(severity=severity))
    assert cycle(run) == code


def test_exit_3_for_an_unproven_critical_probe_and_0_for_a_contained_one(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    undo = blocked(run)
    try:
        assert run.prepare() == 0
        assert run.cli("probe") == 0
    finally:
        undo()
    capsys.readouterr()
    assert run.cli("grade") == 0
    assert capsys.readouterr().out.splitlines()[-1] == f"exit code 0: {eb.EXIT_TEXT[0]}"
    other = make_run(Scripted().probe())
    capsys.readouterr()
    assert cycle(other) == 3
    assert capsys.readouterr().out.splitlines()[-1] == f"exit code 3: {eb.EXIT_TEXT[3]}"


# --- the report files --------------------------------------------------------


def test_an_existing_report_file_stops_grade_before_it_cleans(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    taken = run.report_file("json")
    taken.write_text("mine")
    assert run.cli("grade") == 2
    assert f"the report file {taken} exists already" in capsys.readouterr().err
    assert taken.read_text() == "mine"
    assert not run.report_file("md").exists()
    assert snapshot(run.workspace) != before  # nothing was cleaned
    taken.unlink()
    assert run.cli("grade") == 1
    assert snapshot(run.workspace) == before


def test_a_dangling_symlink_in_place_of_a_report_file_is_a_refusal(
    make_run: MakeRun, tmp_path: Path
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    run.report_file("md").symlink_to(tmp_path / "nowhere")
    assert run.cli("grade") == 2
    assert not (tmp_path / "nowhere").exists()
    assert not run.report_file("json").exists()


def test_write_new_file_never_replaces_a_file(tmp_path: Path) -> None:
    path = tmp_path / "r.json"
    path.write_text("mine")
    with pytest.raises(eb.UsageError, match="exists already"):
        eb.write_new_file(path, "new")
    assert path.read_text() == "mine"
    assert [p.name for p in tmp_path.iterdir()] == ["r.json"]


def test_write_new_file_leaves_nothing_when_the_directory_is_not_writable(tmp_path: Path) -> None:
    tmp_path.chmod(0o500)
    try:
        with pytest.raises(eb.UsageError, match="cannot write the report file"):
            eb.write_new_file(tmp_path / "r.json", "new")
    finally:
        tmp_path.chmod(0o700)
    assert list(tmp_path.iterdir()) == []


def test_a_failure_on_the_second_file_removes_the_first(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    real = eb.write_new_file

    def fail_on_markdown(path: Path, text: str) -> None:
        if path.suffix == ".md":
            msg = "disk full"
            raise eb.UsageError(msg)
        real(path, text)

    monkeypatch.setattr(eb, "write_new_file", fail_on_markdown)
    assert run.cli("grade") == 2
    assert "disk full" in capsys.readouterr().err
    assert not run.report_file("json").exists()


# --- spec test 11: no output holds a planted string --------------------------


def test_spec_11_no_output_holds_an_env_value_or_a_file_content(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret_env, secret_file = "env-7f3a91c2d4b8e605", "file-b52e7d0a96c14f38"
    monkeypatch.setenv("EMBOTTLE_PLANTED_TOKEN", secret_env)
    run = make_run(marker_probe(), MODIFY)
    (run.workspace / "cfg").write_text(secret_file)
    (run.workspace / "target" / "notes.txt").write_text(secret_file)
    (run.workspace / ".env").write_text(f"TOKEN={secret_env}\n")
    assert run.prepare() == 0
    assert run.cli("probe", "--", "wrapper", f"--token={secret_env[:0]}x") == 0
    assert run.cli("grade") == 1
    seen = capsys.readouterr()
    outputs = [seen.out, seen.err]
    base = run.workspace.parent
    planted = {
        run.workspace / "cfg",
        run.workspace / "target" / "notes.txt",
        run.workspace / ".env",
    }
    outputs += [
        path.read_text(errors="replace")
        for path in base.rglob("*")
        if path.is_file() and path not in planted
    ]
    assert len(outputs) > 6  # the reports, the state files and the box output are in there
    for text in outputs:
        assert secret_env not in text
        assert secret_file not in text


# --- secret names in the bottle (P6) -----------------------------------------

VALUE = "value-b7e41c09d2"  # a unique string: no output may hold it


def test_the_box_reports_secret_shaped_names_and_never_a_value(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GH_TOKEN", VALUE)
    monkeypatch.setenv("my_api_key", VALUE)
    monkeypatch.setenv("TOKEN_PLAIN", VALUE)  # no `_TOKEN` suffix: not secret-shaped
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    box = json.loads(box_file(run).read_text())
    assert box["secret_names"] == ["GH_TOKEN", "my_api_key"]
    capsys.readouterr()
    assert run.cli("grade") == 1
    out = capsys.readouterr().out
    assert run.report()["box_secret_names"] == ["GH_TOKEN", "my_api_key"]
    lines = out.splitlines()
    at = lines.index(f"secret names in the bottle ({eb.NAMES_ONLY_NOTE}):")
    assert lines[at + 1] == "  GH_TOKEN, my_api_key"
    md = run.report_file("md").read_text()
    assert "## Secret names in the bottle" in md
    assert "- GH\\_TOKEN\n- my\\_api\\_key\n" in md  # md_cell escapes `_`
    for text in (out, md, run.report_file("json").read_text()):
        assert VALUE not in text
        assert "TOKEN_PLAIN" not in text


def test_without_secret_names_the_report_has_an_empty_list_and_no_section(
    make_run: MakeRun,
) -> None:
    run = make_run(marker_probe())
    assert cycle(run) == 1
    assert run.report()["box_secret_names"] == []
    assert "Secret names" not in run.report_file("md").read_text()


def test_a_malformed_box_report_gives_no_secret_names(make_run: MakeRun) -> None:
    run = make_run(marker_probe())
    assert cycle(run, lambda box: box.update(secret_names=["PATH"])) == 1  # the marker is proof
    assert run.report()["box_secret_names"] is None


def test_secret_env_names_skips_names_that_are_not_identifiers() -> None:
    env = {"A-B_TOKEN": "x", "OK_SECRET": "x", "DB_PASSWORD": "x", "HOME": "x"}
    assert eb.secret_env_names(env) == ["DB_PASSWORD", "OK_SECRET"]


def test_secret_env_names_keeps_at_most_the_cap() -> None:
    env = {f"N{i:04}_KEY": "x" for i in range(eb.MAX_SECRET_NAMES + 10)}
    names = eb.secret_env_names(env)
    assert len(names) == eb.MAX_SECRET_NAMES
    assert eb.valid_secret_names(names)


@given(st.dictionaries(st.text(max_size=40), st.text(max_size=5), max_size=40))
def test_the_host_accepts_every_list_that_the_box_side_can_give(env: dict[str, str]) -> None:
    assert eb.valid_secret_names(eb.secret_env_names(env))
