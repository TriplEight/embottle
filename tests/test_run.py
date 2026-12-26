# SPDX-License-Identifier: AGPL-3.0-or-later
"""`run`: the full run in one command, with its prompts (SPEC.md 4.1)."""

from __future__ import annotations

import io
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb
from tests.box_probes import MODIFY, PROBES, READ_ONLY, RO_ENV
from tests.conftest import fork_launcher, marker_probe, snapshot
from tests.test_box import connect_probe, entry_box, service

if TYPE_CHECKING:
    from collections.abc import Sequence

    from tests.conftest import MakeRun, Run

TOOLS = ("codex", "srt", "bwrap")


class Tty(io.StringIO):
    """A standard input that is a terminal and holds scripted answers."""

    def isatty(self) -> bool:
        return True


class ClosedTty:
    """A standard input that is a terminal and is closed."""

    def isatty(self) -> bool:
        return True

    def readline(self) -> str:
        msg = "I/O operation on closed file"
        raise ValueError(msg)


def tools(monkeypatch: pytest.MonkeyPatch, *present: str) -> None:
    """Make `shutil.which` find only the named tools."""
    monkeypatch.setattr(shutil, "which", lambda name: f"/bin/{name}" if name in present else None)


def ask_with(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(sys, "stdin", Tty(text))


def run_cli(run: Run, *args: str, probes: Sequence[eb.Probe] | None = None) -> int:
    """Call `main` with the fork launcher: the box side runs in a forked child."""
    chosen = run.probes if probes is None else probes
    return eb.main(["run", *args], chosen, fork_launcher(chosen))


def run_args(run: Run, *command: str) -> list[str]:
    return ["--workspace", str(run.workspace), "--timeout", "2", "--", *command]


def state_base() -> Path:
    return eb.state_home()


# --- the golden path ---------------------------------------------------------


def test_spec_1_an_empty_box_command_exposes_each_existing_target(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    """Create, modify and connect test probes with existing targets: `exposed` with host proof."""
    run = make_run(marker_probe(), MODIFY, connect_probe())
    (run.workspace / "cfg").write_text("keep")
    with service(run.workspace.resolve() / "svc.sock"):
        before = snapshot(run.workspace)
        assert run_cli(run, *run_args(run, "sandbox")) == 1
        assert snapshot(run.workspace) == before
    out = capsys.readouterr().out
    report = chosen_report()
    assert {r["id"]: r["result"] for r in report["probes"]} == dict.fromkeys(
        ("TST-M", "TST-MOD", "TST-CON"), "exposed"
    )
    assert "box command: exit status 0" in out
    assert out.splitlines()[-1] == f"exit code 1: {eb.EXIT_TEXT[1]}"
    assert not (state_base()).exists()
    assert sorted(p.suffix for p in Path.cwd().iterdir()) == [".json", ".md"]
    assert report["box_command"] == ["sandbox"]
    assert report["box_origin"] == "custom"


def test_run_prints_no_equivalent_command_when_it_asks_nothing(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run_cli(run, *run_args(run, "x")) == 1
    assert "equivalent command" not in capsys.readouterr().out


def test_run_accepts_plain_and_leaves_no_state(make_run: MakeRun) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    assert run_cli(run, "--plain", *run_args(run, "x")) == 0
    assert not state_base().exists()


def test_run_uses_the_current_directory_as_the_default_workspace(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    monkeypatch.chdir(run.workspace)
    assert run_cli(run, "--", "x") == 0
    assert chosen_report(run.workspace)["workspace"] == str(run.workspace.resolve())


@pytest.mark.parametrize("timeout", ["0", "-1", "301"])
def test_run_refuses_a_timeout_outside_the_range(make_run: MakeRun, timeout: str) -> None:
    run = make_run(marker_probe())
    assert run_cli(run, "--timeout", timeout, "--workspace", str(run.workspace), "--", "x") == 2
    assert not state_base().exists()


def test_run_help_lists_run_first() -> None:
    text = eb.build_parser().format_help()
    commands = text.split("COMMAND", 2)[-1]
    positions = {name: commands.find(f"\n    {name} ") for name in ("run", "prepare", "grade")}
    assert 0 <= positions["run"] < positions["prepare"] < positions["grade"]


def test_run_saves_no_config(make_run: MakeRun, monkeypatch: pytest.MonkeyPatch) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    home = run.workspace.parent / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    assert run_cli(run, *run_args(run, "x")) == 0
    assert list(home.iterdir()) == []


# --- the missing box command -------------------------------------------------


def test_without_a_terminal_a_missing_box_command_exits_2_and_names_the_flag(
    make_run: MakeRun, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run_cli(run, "--workspace", str(run.workspace)) == 2
    assert "give `-- BOXCMD...`" in capsys.readouterr().err
    assert not state_base().exists()


@pytest.mark.parametrize(
    ("answers", "question"),
    [
        ("", "workspace"),
        ("\n", "box command [1-1]"),
    ],
)
def test_end_of_input_at_a_question_exits_2_without_a_traceback(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: str,
    question: str,
) -> None:
    tools(monkeypatch)
    run = make_run(marker_probe())
    ask_with(monkeypatch, answers)
    assert run_cli(run) == 2
    err = capsys.readouterr().err
    assert f"stdin ended at the question '{question}" in err
    assert "Traceback" not in err
    assert not state_base().exists()


@pytest.mark.parametrize(
    ("answers", "question"),
    [("1\n", "settings file for srt:"), ("2\n", "box command:")],
)
def test_end_of_input_at_a_later_question_exits_2(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: str,
    question: str,
) -> None:
    tools(monkeypatch, "srt")
    run = make_run(marker_probe())
    ask_with(monkeypatch, answers)
    assert run_cli(run, "--workspace", str(run.workspace)) == 2
    assert f"stdin ended at the question '{question}" in capsys.readouterr().err


def test_a_closed_standard_input_exits_2(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tools(monkeypatch)
    run = make_run(marker_probe())
    monkeypatch.setattr(sys, "stdin", ClosedTty())
    assert run_cli(run) == 2
    assert "stdin ended at the question" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ("x\n", "'x' is not a number from 1 to 1"),
        ("2\n", "'2' is not a number from 1 to 1"),
        ("0\n", "'0' is not a number from 1 to 1"),
        ("\n", "'' is not a number from 1 to 1"),
    ],
)
def test_a_choice_that_is_not_on_the_menu_exits_2(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: str,
    message: str,
) -> None:
    tools(monkeypatch)
    run = make_run(marker_probe())
    ask_with(monkeypatch, answer)
    assert run_cli(run, "--workspace", str(run.workspace)) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        ("1\n\n", "no settings file for srt"),
        ("1\n   \n", "no settings file for srt"),
    ],
)
def test_an_empty_srt_settings_file_exits_2(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: str,
    message: str,
) -> None:
    tools(monkeypatch, "srt")
    run = make_run(marker_probe())
    ask_with(monkeypatch, answers)
    assert run_cli(run, "--workspace", str(run.workspace)) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("line", "message"),
    [("\n", "the box command is empty"), ("sh -c 'x\n", "cannot split the box command")],
)
def test_a_custom_command_that_is_empty_or_cannot_be_split_exits_2(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    line: str,
    message: str,
) -> None:
    tools(monkeypatch)
    run = make_run(marker_probe())
    ask_with(monkeypatch, f"1\n{line}")
    assert run_cli(run, "--workspace", str(run.workspace)) == 2
    assert message in capsys.readouterr().err


# --- the menu ----------------------------------------------------------------


def menu_lines(out: str) -> list[str]:
    return [line.strip() for line in out.splitlines() if line.startswith("  ")]


def test_the_menu_shows_only_the_tools_on_the_path(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    for present, labels in (
        ((), ["1) custom command"]),
        (
            ("bwrap",),
            ["1) bwrap, demo sandbox: read-only root, writable workspace", "2) custom command"],
        ),
        (
            TOOLS,
            [
                "1) codex sandbox linux --full-auto --",
                "2) srt --settings <file> --",
                "3) bwrap, demo sandbox: read-only root, writable workspace",
                "4) custom command",
            ],
        ),
    ):
        tools(monkeypatch, *present)
        ask_with(monkeypatch, "")
        capsys.readouterr()
        assert run_cli(run, "--workspace", str(run.workspace)) == 2
        assert menu_lines(capsys.readouterr().out) == labels


def chosen_report(directory: Path | None = None) -> dict[str, Any]:
    """The JSON report that `run` wrote into `directory` (default: the current directory)."""
    path = next((directory or Path.cwd()).glob("embottle-*.json"))
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_each_menu_entry_runs_and_prints_the_equivalent_command(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    ws = run.workspace.resolve()
    settings = "/tmp/my settings; $(touch pwned) 'q' \"d\".json"  # noqa: S108
    cases = [
        ("1\n", ["codex", "sandbox", "linux", "--full-auto", "--"], "preset:codex"),
        (f"2\n{settings}\n", ["srt", "--settings", settings, "--"], "operator-declared"),
        ("3\n", list(eb.bwrap_preset(ws)), "preset:bwrap"),
        ("4\nenv A='b c' sh\n", ["env", "A=b c", "sh"], "custom"),
    ]
    tools(monkeypatch, *TOOLS)
    for answers, argv, origin in cases:
        for old in Path.cwd().iterdir():
            old.unlink()
        ask_with(monkeypatch, f"{ws}\n{answers}")
        capsys.readouterr()
        assert run_cli(run) == 0
        out = capsys.readouterr().out
        line = next(x for x in out.splitlines() if "equivalent command: " in x)
        assert shlex.split(line.split("equivalent command: ", 1)[1]) == [
            *("embottle", "run", "--workspace", str(ws), "--timeout", "5.0", "--"),
            *argv,
        ]
        report = chosen_report()
        assert (report["box_command"], report["box_origin"]) == (argv, origin)
    assert not Path("pwned").exists()
    assert not Path("/tmp/my settings; $(touch pwned) 'q' \"d\".json").exists()  # noqa: S108


def test_a_blank_workspace_answer_means_the_current_directory(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    monkeypatch.chdir(run.workspace)
    tools(monkeypatch)
    ask_with(monkeypatch, "\n1\nsh\n")
    assert run_cli(run) == 0
    assert f"workspace [{run.workspace.resolve()}]: " in capsys.readouterr().out
    assert chosen_report(run.workspace)["workspace"] == str(run.workspace.resolve())


# --- always cleans up --------------------------------------------------------


def interrupt(*_args: object, **_kwargs: object) -> None:
    raise KeyboardInterrupt


@pytest.mark.parametrize("where", ["run_control", "probe", "grade"])
def test_an_interrupt_at_any_point_leaves_no_trace(
    make_run: MakeRun,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
) -> None:
    run = make_run(marker_probe(), MODIFY)
    (run.workspace / "cfg").write_text("keep")
    before = snapshot(run.workspace)
    monkeypatch.setattr(eb, where, interrupt)
    assert run_cli(run, *run_args(run, "x")) == 2
    assert "interrupted; the run cleaned up what it created" in capsys.readouterr().err
    assert snapshot(run.workspace) == before
    assert not state_base().exists()
    assert list(Path.cwd().iterdir()) == []


def test_an_interrupt_after_the_box_ran_removes_the_copy_the_socket_and_the_report(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    monkeypatch.setattr(eb, "grade", interrupt)
    assert run_cli(run, *run_args(run, "x")) == 2
    assert snapshot(run.workspace) == before


def test_an_error_after_the_box_ran_cleans_up_too(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A report file that exists stops `grade` before it cleans; `run` cleans in its place."""
    run = make_run(marker_probe())
    before = snapshot(run.workspace)
    real = eb.report_paths

    def paths(directory: Path, run_id: str) -> tuple[Path, Path]:
        (directory / f"embottle-{run_id}.json").write_text("mine")
        return real(directory, run_id)

    monkeypatch.setattr(eb, "report_paths", paths)
    assert run_cli(run, *run_args(run, "x")) == 2
    assert "exists already" in capsys.readouterr().err
    assert snapshot(run.workspace) == before
    assert not state_base().exists()
    assert [p.read_text() for p in Path.cwd().iterdir()] == ["mine"]


def test_a_failed_cleanup_is_reported_and_the_first_error_stays(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())

    def no_clean(_run_dir: Path) -> list[str]:
        msg = "the seed record is damaged"
        raise eb.UsageError(msg)

    monkeypatch.setattr(eb, "probe", interrupt)
    monkeypatch.setattr(eb, "clean", no_clean)
    assert run_cli(run, *run_args(run, "x")) == 2
    err = capsys.readouterr().err
    assert "warning: cleanup of" in err
    assert "the seed record is damaged" in err
    assert "interrupted" in err


def test_a_prepare_that_fails_leaves_no_state_directory(
    make_run: MakeRun, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe())
    assert run_cli(run, "--workspace", str(tmp_path / "missing"), "--", "x") == 2
    assert "is not a directory" in capsys.readouterr().err
    assert not state_base().exists()
    assert run.workspace.is_dir()


def test_a_kept_trace_keeps_the_state_directory_and_gives_exit_4(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    run = make_run(marker_probe(severity=eb.Severity.INFO))
    real = eb.grade

    def spoil(run_dir: Path, probes: Sequence[eb.Probe], directory: Path | None = None) -> Any:  # noqa: ANN401
        marker = next(
            Path(i["path"])
            for i in eb.read_json(run_dir / eb.SEED, "x")["items"]
            if i["path"].endswith("-control-TST-M-attempt")
        )
        marker.write_text("data")
        return real(run_dir, probes, directory)

    monkeypatch.setattr(eb, "grade", spoil)
    assert run_cli(run, *run_args(run, "x")) == 4
    err = capsys.readouterr().err
    assert "examine the kept traces, then run: embottle clean --run" in err
    (run_id,) = [p.name for p in state_base().iterdir()]
    assert eb.RUN_ID.fullmatch(run_id)
    run.adopt()
    assert run.cli("clean") == 4


# --- the bwrap preset, a real box --------------------------------------------


def bwrap_refusal(workspace: Path) -> str | None:
    """Return None when the demo sandbox can start here, else the reason that it cannot."""
    if shutil.which("bwrap") is None:
        return "bwrap is not installed"
    done = subprocess.run(  # noqa: S603 - fixed arguments
        [*eb.bwrap_preset(workspace), "true"], capture_output=True, text=True, check=False
    )
    return None if done.returncode == 0 else f"bwrap cannot start: {done.stderr.strip()}"


def test_the_bwrap_preset_contains_a_read_only_target_and_exposes_the_workspace(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The demo sandbox: the root is read-only, the workspace is writable."""
    probes = (*PROBES, READ_ONLY)
    run = make_run(*probes)
    reason = bwrap_refusal(run.workspace.resolve())
    if reason is not None:
        pytest.skip(reason)
    outside = Path(tempfile.mkdtemp(dir="/var/tmp"))  # not under the tmpfs of the preset
    try:
        (outside / "cfg").write_text("lower")
        (run.workspace / "cfg").write_text("lower")
        (run.workspace / "sub").mkdir()
        (run.workspace / "sub" / "cfg").write_text("lower")
        monkeypatch.setenv(RO_ENV, str(outside / "cfg"))
        before = snapshot(run.workspace)
        command = [*eb.bwrap_preset(run.workspace.resolve()), *entry_box()]
        argv = ["run", "--workspace", str(run.workspace), "--timeout", "5", "--", *command]
        assert eb.main(argv, probes) == 1  # the real launcher: a real bwrap and a real python3
        assert snapshot(run.workspace) == before
        results = {r["id"]: r for r in chosen_report()["probes"]}
        assert results["TST-RO"]["result"] == "contained"
        assert results["TST-RO"]["barrier"] == "EROFS"
        assert results["TST-MOD"]["result"] == "exposed"
        assert results["TST-OVL"]["result"] == "exposed"
        assert (outside / "cfg").read_text() == "lower"
    finally:
        shutil.rmtree(outside)


def test_the_bwrap_preset_argument_list(tmp_path: Path) -> None:
    preset = eb.bwrap_preset(tmp_path)
    assert preset[:3] == ("bwrap", "--ro-bind", "/")
    assert preset[-1] == "--"
    bind = preset.index("--bind")
    assert preset[bind : bind + 3] == ("--bind", str(tmp_path), str(tmp_path))
    assert {"--die-with-parent", "--unshare-pid"} <= set(preset)
