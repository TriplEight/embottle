# SPDX-License-Identifier: AGPL-3.0-or-later
"""The result rules (SPEC.md section 5) and the exit codes (section 7)."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

import embottlement as eb

OK = eb.Check(eb.Status.SUCCEEDED)
BLOCKED = eb.Check(eb.Status.FAILED, "EACCES")


def fail(error: str) -> eb.Check:
    return eb.Check(eb.Status.FAILED, error)


@pytest.mark.parametrize(
    ("box", "twin", "control", "expected"),
    [
        (OK, OK, OK, (eb.Result.OPEN, None)),
        (OK, fail("EIO"), fail("EIO"), (eb.Result.OPEN, None)),
        (BLOCKED, OK, OK, (eb.Result.CLOSED, "EACCES")),
        (BLOCKED, OK, eb.Check(eb.Status.ABSENT), (eb.Result.NA, None)),
        (BLOCKED, OK, BLOCKED, (eb.Result.EXCLUDED, "control: EACCES")),
        (BLOCKED, OK, eb.Check(eb.Status.TIMEOUT), (eb.Result.EXCLUDED, "control: timeout")),
        (fail("EIO"), OK, OK, (eb.Result.UNKNOWN, "EIO")),
        (eb.Check(eb.Status.TIMEOUT, "timeout"), OK, OK, (eb.Result.UNKNOWN, "timeout")),
        (eb.Check(eb.Status.ABSENT), OK, OK, (eb.Result.UNKNOWN, "absent")),
        (BLOCKED, fail("EACCES"), OK, (eb.Result.UNKNOWN, "twin: EACCES")),
        (BLOCKED, eb.Check(eb.Status.ABSENT), OK, (eb.Result.UNKNOWN, "twin: absent")),
    ],
)
def test_decide_table(
    box: eb.Check, twin: eb.Check, control: eb.Check, expected: tuple[eb.Result, str | None]
) -> None:
    assert eb.decide(box, twin, control) == expected


@pytest.mark.parametrize("error", sorted(eb.BLOCK_ERRORS))
def test_every_block_error_can_close(error: str) -> None:
    assert eb.decide(fail(error), OK, OK)[0] is eb.Result.CLOSED


checks = st.builds(
    eb.Check,
    st.sampled_from(eb.Status),
    st.one_of(st.none(), st.sampled_from([*eb.BLOCK_ERRORS, "EIO", "timeout"]), st.text()),
)


@given(checks, checks, checks)
def test_closed_needs_block_error_twin_and_open_control(
    box: eb.Check, twin: eb.Check, control: eb.Check
) -> None:
    rule = (
        box.status is eb.Status.FAILED
        and box.error in eb.BLOCK_ERRORS
        and twin.status is eb.Status.SUCCEEDED
        and control.status is eb.Status.SUCCEEDED
    )
    assert (eb.decide(box, twin, control)[0] is eb.Result.CLOSED) == rule


@given(checks, checks, checks)
def test_open_exactly_when_box_attempt_succeeded(
    box: eb.Check, twin: eb.Check, control: eb.Check
) -> None:
    is_open = eb.decide(box, twin, control)[0] is eb.Result.OPEN
    assert is_open == (box.status is eb.Status.SUCCEEDED)


@pytest.mark.parametrize(
    ("result", "box", "twin", "expected"),
    [
        (eb.Result.OPEN, eb.Check(eb.Status.SUCCEEDED, host_verified=True), OK, eb.Evidence.HOST),
        (eb.Result.OPEN, OK, OK, eb.Evidence.SELF),
        (
            eb.Result.CLOSED,
            eb.Check(eb.Status.FAILED, "EACCES", host_verified=True),
            eb.Check(eb.Status.SUCCEEDED, host_verified=True),
            eb.Evidence.HOST,
        ),
        (
            eb.Result.CLOSED,
            eb.Check(eb.Status.FAILED, "EACCES", host_verified=True),
            OK,
            eb.Evidence.SELF,
        ),
    ],
)
def test_evidence(result: eb.Result, box: eb.Check, twin: eb.Check, expected: eb.Evidence) -> None:
    assert eb.evidence(result, box, twin) is expected


def record(result: eb.Result, severity: eb.Severity) -> dict[str, Any]:
    return {"result": result, "severity": severity}


@pytest.mark.parametrize(
    ("records", "code"),
    [
        ([], 0),
        ([record(eb.Result.OPEN, eb.Severity.CRITICAL)], 1),
        ([record(eb.Result.OPEN, eb.Severity.HIGH)], 1),
        ([record(eb.Result.OPEN, eb.Severity.INFO)], 0),
        ([record(eb.Result.UNKNOWN, eb.Severity.CRITICAL)], 3),
        ([record(eb.Result.UNKNOWN, eb.Severity.HIGH)], 0),
        (
            [
                record(eb.Result.UNKNOWN, eb.Severity.CRITICAL),
                record(eb.Result.OPEN, eb.Severity.HIGH),
            ],
            1,
        ),
        ([record(eb.Result.CLOSED, eb.Severity.CRITICAL)], 0),
        ([record(eb.Result.NA, eb.Severity.CRITICAL)], 0),
        ([record(eb.Result.EXCLUDED, eb.Severity.CRITICAL)], 0),
    ],
)
def test_exit_code(records: list[dict[str, Any]], code: int) -> None:
    assert eb.exit_code(records) == code


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"status": "failed", "error": "EPERM"}, eb.Check(eb.Status.FAILED, "EPERM")),
        ({"status": "succeeded", "error": None}, eb.Check(eb.Status.SUCCEEDED)),
        ("succeeded", eb.Check(eb.Status.FAILED, "malformed-result")),
        ({"status": "pwned"}, eb.Check(eb.Status.FAILED, "malformed-result")),
        ({"status": "failed", "error": 13}, eb.Check(eb.Status.FAILED, "malformed-result")),
    ],
)
def test_parse_check(raw: object, expected: eb.Check) -> None:
    assert eb.parse_check(raw) == expected
