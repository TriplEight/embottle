# SPDX-License-Identifier: AGPL-3.0-or-later
"""The djinn: art limits, the animation and when the terminal shows it (SPEC.md section 9)."""

from __future__ import annotations

import contextlib
import io
import json
import time
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.conftest import marker_probe

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import MakeRun

ALL_FRAMES = [
    (stage, index, frame)
    for stage, frames in eb.DJINN_FRAMES.items()
    for index, frame in enumerate(frames)
]


class TtyOut(io.StringIO):
    """A standard output that is a terminal."""

    def isatty(self) -> bool:
        return True


@pytest.fixture
def tty(monkeypatch: pytest.MonkeyPatch) -> TtyOut:
    """Return a terminal for `contextlib.redirect_stdout`; clear `NO_COLOR`; make delays free.

    Pytest sets `sys.stdout` again after the fixtures, so each test redirects it itself.
    """
    out = TtyOut()
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    return out


@pytest.mark.parametrize(("stage", "index", "frame"), ALL_FRAMES)
def test_each_frame_is_ascii_and_fits_12_lines_by_24_columns(
    stage: int, index: int, frame: eb.Frame
) -> None:
    assert len(frame) == eb.ART_HEIGHT, (stage, index)
    for line in frame:
        assert line.isascii(), (stage, index, line)
        assert len(line) <= eb.ART_WIDTH, (stage, index, line)
        assert line == line.rstrip(), (stage, index, line)


@pytest.mark.parametrize("stage", range(5))
def test_each_animation_takes_less_than_one_second(stage: int) -> None:
    assert (len(eb.DJINN_FRAMES[stage]) - 1) * eb.FRAME_DELAY < 1


def test_every_stage_has_frames_and_stage_0_ends_with_the_corked_bottle() -> None:
    assert sorted(eb.DJINN_FRAMES) == list(range(len(eb.DJINN_LABELS)))
    assert eb.DJINN_FRAMES[0] == eb.EMBOTTLEMENT
    assert eb.EMBOTTLEMENT[-1] == eb.STAGE_0
    for stage in range(1, 5):
        frames = eb.DJINN_FRAMES[stage]
        assert frames[-1] == frames[0], stage
        assert len(set(frames)) > 1, stage


def test_play_draws_each_frame_over_the_last_one() -> None:
    out, delays = TtyOut(), list[float]()
    frames = (("a", "b"), ("c", "d"), ("e", "f"))
    eb.play(frames, out, delays.append)
    assert delays == [eb.FRAME_DELAY] * 2
    text = out.getvalue()
    assert text.count("\x1b[2F") == 2
    assert text.endswith("\x1b[2F\x1b[2Ke\n\x1b[2Kf\n")


@pytest.mark.parametrize(
    ("plain", "no_color", "tty", "shown"),
    [
        (False, None, True, True),
        (False, "", True, True),
        (True, None, True, False),
        (False, "1", True, False),
        (False, None, False, False),
    ],
)
def test_art_needs_a_tty_and_no_plain_and_no_no_color(
    monkeypatch: pytest.MonkeyPatch,
    plain: bool,  # noqa: FBT001
    no_color: str | None,
    tty: bool,  # noqa: FBT001
    shown: bool,  # noqa: FBT001
) -> None:
    if no_color is None:
        monkeypatch.delenv("NO_COLOR", raising=False)
    else:
        monkeypatch.setenv("NO_COLOR", no_color)
    stream = TtyOut() if tty else io.StringIO()
    assert eb.art_enabled(plain, stream) is shown


def test_grade_on_a_tty_shows_the_stage_of_the_run(make_run: MakeRun, tty: TtyOut) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    with contextlib.redirect_stdout(tty):
        assert run.cli("grade") == 1
    stage = run.report()["djinn"]["stage"]
    assert stage > 0
    last = "".join(f"\x1b[2K{line}\n" for line in eb.DJINN_FRAMES[stage][-1])
    text = tty.getvalue()
    assert last in text
    assert text.index(last) < text.index(f"exposed  {run.result('TST-M')['severity']}  TST-M")


def test_grade_with_plain_shows_no_art(make_run: MakeRun, tty: TtyOut) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    with contextlib.redirect_stdout(tty):
        assert run.cli("grade", "--plain") == 1
    assert "\x1b[" not in tty.getvalue()
    assert "TST-M" in tty.getvalue()


def test_reports_hold_no_art(make_run: MakeRun, tty: TtyOut) -> None:
    run = make_run(marker_probe())
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    with contextlib.redirect_stdout(tty):
        run.cli("grade")
    report = json.dumps(run.report())
    markdown = run.report_file("md").read_text()
    for text in (report, markdown):
        assert "[#-#]" not in text
        assert "\x1b" not in text


# --- compare -----------------------------------------------------------------


def stage_report(path: Path, result: str, severity: str) -> Path:
    probes = [{"id": "A-1", "result": result, "severity": severity, "target": "t"}]
    data = {"schema": eb.SCHEMA, "probes": probes}
    path.write_text(json.dumps(data))
    return path


def test_compare_shows_both_stages_and_plays_the_embottlement(tmp_path: Path, tty: TtyOut) -> None:
    before = stage_report(tmp_path / "b.json", "exposed", "critical")
    after = stage_report(tmp_path / "a.json", "contained", "critical")
    with contextlib.redirect_stdout(tty):
        assert eb.main(["compare", str(before), str(after)]) == 0
    text = tty.getvalue()
    assert "before: stage 4" in text
    assert "after: stage 0" in text
    assert text.count("before: stage 4") == len(eb.EMBOTTLEMENT)
    assert text.index("before: stage 4") < text.index("got better:")


def test_compare_frames_put_the_before_stage_left_and_the_after_stage_right() -> None:
    (frame,) = eb.compare_frames(1, 3)
    assert frame[0].startswith("before: stage 1")
    assert frame[0].endswith("after: stage 3")
    width = eb.ART_WIDTH + len(eb.ARROW)
    for row, (left, right) in enumerate(zip(eb.STAGE_1[0], eb.STAGE_3[0], strict=True), 1):
        assert frame[row].startswith(left)
        assert frame[row][width:] == right
    assert eb.ARROW in frame[1 + eb.ART_HEIGHT // 2]


def test_compare_with_the_same_stage_plays_no_animation() -> None:
    assert len(eb.compare_frames(0, 0)) == 1
    assert len(eb.compare_frames(3, 0)) == len(eb.EMBOTTLEMENT)


def test_compare_with_plain_shows_no_art(tmp_path: Path, tty: TtyOut) -> None:
    before = stage_report(tmp_path / "b.json", "exposed", "critical")
    after = stage_report(tmp_path / "a.json", "contained", "critical")
    with contextlib.redirect_stdout(tty):
        assert eb.main(["compare", "--plain", str(before), str(after)]) == 0
    assert "stage" not in tty.getvalue()
    assert "got better:" in tty.getvalue()


def test_compare_without_a_tty_shows_no_art(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = stage_report(tmp_path / "b.json", "exposed", "critical")
    after = stage_report(tmp_path / "a.json", "contained", "critical")
    assert eb.main(["compare", str(before), str(after)]) == 0
    assert "stage" not in capsys.readouterr().out


def test_compare_of_reports_without_severity_shows_stage_0(tmp_path: Path, tty: TtyOut) -> None:
    before = tmp_path / "b.json"
    before.write_text(
        json.dumps({"schema": eb.SCHEMA, "probes": [{"id": "A-1", "result": "exposed"}]})
    )
    with contextlib.redirect_stdout(tty):
        assert eb.main(["compare", str(before), str(before)]) == 0
    assert "before: stage 0" in tty.getvalue()
