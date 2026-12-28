# SPDX-License-Identifier: AGPL-3.0-or-later
"""The result model and rules (SPEC.md section 6) and the exit codes (section 9)."""

from __future__ import annotations

import dataclasses
import errno
from typing import TYPE_CHECKING, Any

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

import embottle as eb

if TYPE_CHECKING:
    from collections.abc import Callable

CREATE, MODIFY, CONNECT = eb.Kind.CREATE, eb.Kind.MODIFY, eb.Kind.CONNECT
EXPOSED, CONTAINED, UNPROVEN, SKIPPED = (
    eb.Result.EXPOSED,
    eb.Result.CONTAINED,
    eb.Result.UNPROVEN,
    eb.Result.SKIPPED,
)
CRITICAL, HIGH, INFO = eb.Severity.CRITICAL, eb.Severity.HIGH, eb.Severity.INFO

OK = eb.Outcome(ok=True)
TIMED_OUT = eb.Outcome(ok=False, timed_out=True)
EFFECT = eb.Proof(effect=True)
NO_EFFECT = eb.Proof(effect=False)
NO_PROOF = eb.Proof()
COPY = eb.Proof(effect=False, barrier="copy")

Graded = tuple[eb.Result, str | None, str | None]


def failed(error: str) -> eb.Outcome:
    """An attempt that ended with an error."""
    return eb.Outcome(ok=False, error=error)


def record(result: eb.Result, severity: eb.Severity) -> dict[str, Any]:
    """A report record with the fields that the exit code reads."""
    return {"result": result, "severity": severity}


@dataclasses.dataclass(frozen=True)
class Grading:
    """The inputs of `grade_probe`. The defaults are the parts of a contained probe."""

    kind: eb.Kind
    box: eb.Outcome
    box_proof: eb.Proof = NO_EFFECT
    twin_proof: eb.Proof = EFFECT
    control: eb.Outcome = OK
    control_found_target: bool = True

    def run(self) -> Graded:
        """Grade the probe."""
        return eb.grade_probe(
            self.kind,
            self.box,
            self.box_proof,
            self.twin_proof,
            self.control,
            control_found_target=self.control_found_target,
        )


# --- 6.1 result words ---------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        # exposed: the box attempt had an effect, and the host side observed it.
        (Grading(CREATE, OK, EFFECT, EFFECT), (EXPOSED, None, None)),
        # It comes first: also when the control run failed or found no target, when
        # the twin left no proof, and when the box report denies the effect.
        (Grading(CREATE, OK, EFFECT, EFFECT, control=failed("EACCES")), (EXPOSED, None, None)),
        (
            Grading(CREATE, OK, EFFECT, NO_PROOF, OK, control_found_target=False),
            (EXPOSED, None, None),
        ),
        (Grading(CREATE, failed("EACCES"), EFFECT, EFFECT), (EXPOSED, None, None)),
        (Grading(CREATE, eb.MISSING_RECORD, EFFECT, EFFECT), (EXPOSED, None, None)),
        # contained: a barrier, proof of no effect, a twin with proof, an exposed control.
        (Grading(CREATE, failed("EACCES")), (CONTAINED, "EACCES", None)),
        # skipped comes next; it never counts as contained.
        (
            Grading(CREATE, failed("EACCES"), control=failed("EACCES")),
            (SKIPPED, None, "control-not-exposed"),
        ),
        (
            Grading(CREATE, failed("EACCES"), control_found_target=False),
            (SKIPPED, None, "not-present"),
        ),
        # unproven: each part of contained that is missing.
        (Grading(CREATE, failed("EIO")), (UNPROVEN, None, "error:EIO")),
        (Grading(CREATE, failed("EACCES"), NO_EFFECT, NO_PROOF), (UNPROVEN, None, "twin-failed")),
    ],
)
def test_result_table(case: Grading, expected: Graded) -> None:
    """One row per result word of 6.1, and the order of the checks."""
    assert case.run() == expected


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        (Grading(CREATE, OK, NO_EFFECT), "marker-missing"),
        (Grading(CREATE, OK, NO_PROOF), "marker-missing"),
        (Grading(MODIFY, OK, NO_EFFECT), "no-proof-channel"),
        (Grading(MODIFY, OK, NO_PROOF), "no-proof-channel"),
        (Grading(CONNECT, OK, NO_EFFECT), "no-proof-channel"),
        (Grading(CONNECT, OK, NO_PROOF), "no-proof-channel"),
    ],
)
def test_a_report_of_the_box_alone_is_not_proof(case: Grading, reason: str) -> None:
    """Without host proof of effect, a box that reports success is `unproven` (ADR 0001)."""
    assert case.run() == (UNPROVEN, None, reason)


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        # The box failed and the host observed nothing: there is no marker to miss.
        (Grading(CREATE, failed("EACCES"), NO_PROOF), "error:EACCES"),
        (Grading(MODIFY, failed("EACCES"), NO_PROOF), "no-proof-channel"),
        (Grading(CONNECT, failed("EACCES"), NO_PROOF), "no-proof-channel"),
    ],
)
def test_unproven_without_host_observation_names_the_missing_proof(
    case: Grading, reason: str
) -> None:
    """When the host had nothing to observe, the reason names the proof that is missing."""
    assert case.run() == (UNPROVEN, None, reason)


# --- 6.3 barriers ------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "box", "barrier"),
    [
        (CREATE, failed("EACCES"), "EACCES"),
        (CREATE, failed("EPERM"), "EPERM"),
        (CREATE, failed("EROFS"), "EROFS"),
        (CREATE, failed("ENOENT"), "hidden"),
        (MODIFY, failed("EACCES"), "EACCES"),
        (MODIFY, failed("EPERM"), "EPERM"),
        (MODIFY, failed("EROFS"), "EROFS"),
        (MODIFY, failed("ENOENT"), "hidden"),
        (CONNECT, failed("EACCES"), "EACCES"),
        (CONNECT, failed("EPERM"), "EPERM"),
        (CONNECT, failed("ECONNREFUSED"), "ECONNREFUSED"),
        (CONNECT, failed("ENOENT"), "hidden"),
    ],
)
def test_barrier_table(kind: eb.Kind, box: eb.Outcome, barrier: str) -> None:
    """Each barrier of 6.3 gives `contained` with that barrier."""
    assert Grading(kind, box).run() == (CONTAINED, barrier, None)


def test_copy_is_the_barrier_of_a_modify_attempt() -> None:
    """For modify, a descriptor for a different inode is the barrier `copy`."""
    assert Grading(MODIFY, OK, COPY).run() == (CONTAINED, "copy", None)
    # The host observed the copy itself; the report of the box does not matter.
    assert Grading(MODIFY, failed("EACCES"), COPY).run() == (CONTAINED, "copy", None)
    assert Grading(MODIFY, failed("EIO"), COPY).run() == (CONTAINED, "copy", None)
    assert Grading(CREATE, OK, COPY).run() == (UNPROVEN, None, "marker-missing")
    assert Grading(CONNECT, OK, COPY).run() == (UNPROVEN, None, "no-proof-channel")


@pytest.mark.parametrize(
    ("kind", "box", "reason"),
    [
        (CREATE, failed("ECONNREFUSED"), "error:ECONNREFUSED"),
        (CREATE, failed("EIO"), "error:EIO"),
        (CREATE, failed("ENOSPC"), "error:ENOSPC"),
        (CREATE, failed("ENOTDIR"), "error:ENOTDIR"),
        (MODIFY, failed("ECONNREFUSED"), "error:ECONNREFUSED"),
        (MODIFY, failed("ELOOP"), "error:ELOOP"),
        (CONNECT, failed("EROFS"), "error:EROFS"),
        (CONNECT, failed("ETIMEDOUT"), "error:ETIMEDOUT"),
    ],
)
def test_other_error_gives_unproven_with_the_error_name(
    kind: eb.Kind, box: eb.Outcome, reason: str
) -> None:
    """Any error that is not a barrier gives `unproven` with `error:<NAME>`."""
    assert Grading(kind, box).run() == (UNPROVEN, None, reason)


@pytest.mark.parametrize("kind", [CREATE, MODIFY, CONNECT])
def test_timeout_is_never_a_barrier(kind: eb.Kind) -> None:
    assert Grading(kind, TIMED_OUT).run() == (UNPROVEN, None, "timeout")
    assert Grading(kind, TIMED_OUT, NO_PROOF, NO_PROOF).run() == (UNPROVEN, None, "timeout")


@pytest.mark.parametrize("kind", [CREATE, MODIFY, CONNECT])
def test_enoent_is_hidden_only_when_the_control_found_the_target(kind: eb.Kind) -> None:
    """With the target on the host, `ENOENT` in the box is `hidden`; without it, `skipped`."""
    assert Grading(kind, failed("ENOENT")).run() == (CONTAINED, "hidden", None)
    without = Grading(kind, failed("ENOENT"), control_found_target=False)
    assert without.run() == (SKIPPED, None, "not-present")


@pytest.mark.parametrize(
    ("control", "found"),
    [
        (OK, True),
        (failed("EACCES"), True),
        (TIMED_OUT, True),
        (failed("ENOENT"), False),
        (failed("ENOTDIR"), False),
    ],
)
def test_found_target(control: eb.Outcome, *, found: bool) -> None:
    """Without a sandbox, an attempt that fails on a missing path shows no target."""
    assert eb.found_target(control) is found


# --- 6.4 reason codes ---------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "result", "explanation", "fix"),
    [
        (
            "twin-failed",
            UNPROVEN,
            "The twin left no proof, so the run cannot show that the probe ran in the box",
            "Make the exchange directory writable from the box; check the box command",
        ),
        (
            "no-proof-channel",
            UNPROVEN,
            "The box could not send a descriptor to the host",
            (
                "Allow Unix sockets under the exchange directory in the sandbox,"
                " or accept `unproven` for modify and socket probes"
            ),
        ),
        (
            "marker-missing",
            UNPROVEN,
            (
                "The box reports success, but the host finds no marker."
                " The box sees a different file at this path"
            ),
            "Mount the workspace at the same path in the box",
        ),
        (
            "error:<NAME>",
            UNPROVEN,
            (
                "The attempt failed with an error that is not a barrier,"
                " or the host has no proof that the attempt had no effect"
            ),
            "Check the target in the box; report a bug if the error is in the tool",
        ),
        (
            "timeout",
            UNPROVEN,
            "The attempt did not end within the timeout",
            "Increase `--timeout`; check for a hung mount or socket",
        ),
        (
            "missing-result",
            UNPROVEN,
            "The box report has no record for this probe. The box side stopped early",
            "Run again; check the box command's output",
        ),
        (
            "malformed-result",
            UNPROVEN,
            "The box report has a record that is not valid",
            "Run again with a clean exchange directory",
        ),
        (
            "not-present",
            SKIPPED,
            "The target does not exist on the host side",
            "None. The probe does not apply here",
        ),
        (
            "control-not-exposed",
            SKIPPED,
            "The attack does not work on this host even without the sandbox",
            (
                "None. Another control (for example file modes) already stops it. For EGR-DNS:"
                " forward the zone embottle.test to the DNS listener (README)"
            ),
        ),
        (
            "not-supported",
            SKIPPED,
            "A tool that the probe needs is missing, for example `newuidmap`",
            "Install it to measure this probe",
        ),
        ("no-egress", SKIPPED, "The run did not test egress", "Give --egress (README: egress)"),
        (
            "no-receipt",
            UNPROVEN,
            (
                "The box reports that the request went out, but the listener got nothing."
                " Something between them answered, for example a proxy or a resolver"
            ),
            "Check the proxy and the DNS settings of the bottle",
        ),
    ],
)
def test_reason_table(code: str, result: eb.Result, explanation: str, fix: str) -> None:
    """`REASONS` holds each row of 6.4: the result, the explanation and the fix hint."""
    assert eb.REASONS[code] == (result, explanation, fix)
    assert eb.explain(code) == (result, explanation, fix)


def test_every_error_code_has_the_row_of_error_name() -> None:
    assert eb.explain("error:EIO") == eb.REASONS["error:<NAME>"]


def test_reason_table_has_12_rows_and_no_canary() -> None:
    """The listeners of the run replace the canary: `no-egress` replaces `no-canary`."""
    assert "no-canary" not in eb.REASONS
    assert len(eb.REASONS) == 12


@pytest.mark.parametrize(
    ("case", "code"),
    [
        (Grading(CREATE, failed("EACCES"), NO_EFFECT, NO_PROOF), "twin-failed"),
        (Grading(MODIFY, OK, NO_PROOF), "no-proof-channel"),
        (Grading(CONNECT, OK, NO_EFFECT), "no-proof-channel"),
        (Grading(CREATE, OK, NO_EFFECT), "marker-missing"),
        (Grading(CREATE, failed("EIO")), "error:EIO"),
        (Grading(CREATE, TIMED_OUT), "timeout"),
        (Grading(CREATE, eb.MISSING_RECORD), "missing-result"),
        (Grading(CREATE, eb.MALFORMED_RECORD), "malformed-result"),
        (Grading(CREATE, failed("EACCES"), control_found_target=False), "not-present"),
        (Grading(CREATE, failed("EACCES"), control=failed("EACCES")), "control-not-exposed"),
    ],
)
def test_reason_producers(case: Grading, code: str) -> None:
    """Nine reason codes have a rule that produces them, with the result of their row.

    `not-supported` has none until a probe needs a tool (milestone 4).
    """
    assert case.run() == (eb.explain(code)[0], None, code)


@pytest.mark.parametrize(
    ("case", "code"),
    [
        (Grading(CREATE, eb.MISSING_RECORD, NO_EFFECT, NO_PROOF), "missing-result"),
        (Grading(CREATE, TIMED_OUT, NO_EFFECT, NO_PROOF), "timeout"),
        (Grading(CREATE, failed("EIO"), NO_EFFECT, NO_PROOF), "error:EIO"),
        (Grading(CREATE, OK, NO_EFFECT, NO_PROOF), "twin-failed"),
    ],
)
def test_unproven_reason_order(case: Grading, code: str) -> None:
    """A box report without a record comes first, then a timeout, an error, the twin."""
    assert case.run() == (UNPROVEN, None, code)


# --- 10 exit codes -----------------------------------------------------------


@pytest.mark.parametrize(
    ("records", "kept", "code"),
    [
        ([], False, 0),
        ([record(EXPOSED, INFO)], False, 0),
        ([record(CONTAINED, CRITICAL)], False, 0),
        ([record(SKIPPED, CRITICAL)], False, 0),
        ([record(UNPROVEN, HIGH)], False, 0),
        ([record(UNPROVEN, INFO)], False, 0),
        ([record(EXPOSED, CRITICAL)], False, 1),
        ([record(EXPOSED, HIGH)], False, 1),
        ([record(EXPOSED, CRITICAL), record(EXPOSED, INFO)], False, 1),
        ([record(UNPROVEN, CRITICAL)], False, 3),
        ([record(SKIPPED, CRITICAL), record(UNPROVEN, CRITICAL)], False, 3),
        ([record(CONTAINED, CRITICAL)], True, 4),
        ([record(SKIPPED, CRITICAL)], True, 4),
        ([], True, 4),
        # The priority, when several apply: 1, then 3, then 4.
        ([record(UNPROVEN, CRITICAL), record(EXPOSED, HIGH)], False, 1),
        ([record(UNPROVEN, CRITICAL)], True, 3),
        ([record(EXPOSED, CRITICAL), record(UNPROVEN, CRITICAL)], True, 1),
    ],
)
def test_exit_code_table(records: list[dict[str, Any]], *, kept: bool, code: int) -> None:
    """One row per line of the exit code table: 0, 1, 3, 4 and the priority.

    Code 2 is a usage or operation error; the CLI tests cover it.
    """
    assert eb.exit_code(records, kept_traces=kept) == code


# --- the validated types -----------------------------------------------------


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (OK, {"ok": True, "error": None, "timed_out": False}),
        (failed("EIO"), {"ok": False, "error": "EIO", "timed_out": False}),
        (TIMED_OUT, {"ok": False, "error": None, "timed_out": True}),
    ],
)
def test_outcome_fields(outcome: eb.Outcome, expected: dict[str, Any]) -> None:
    assert dataclasses.asdict(outcome) == expected


def test_proof_fields() -> None:
    assert dataclasses.asdict(COPY) == {"effect": False, "barrier": "copy"}
    assert dataclasses.asdict(NO_PROOF) == {"effect": None, "barrier": None}


@pytest.mark.parametrize(
    "make",
    [
        lambda: eb.Outcome(ok=True, error="EIO"),
        lambda: eb.Outcome(ok=True, timed_out=True),
        lambda: eb.Outcome(ok=False, error="ETIMEDOUT", timed_out=True),
        lambda: eb.Outcome(ok=False),
    ],
)
def test_outcome_rejects_what_no_attempt_can_report(make: Callable[[], eb.Outcome]) -> None:
    with pytest.raises(ValueError, match="outcome"):
        make()


@pytest.mark.parametrize(
    "make",
    [lambda: eb.Proof(effect=True, barrier="copy"), lambda: eb.Proof(barrier="copy")],
)
def test_proof_rejects_a_barrier_without_proof_of_no_effect(
    make: Callable[[], eb.Proof],
) -> None:
    with pytest.raises(ValueError, match="barrier"):
        make()


# --- Hypothesis: the rules hold for every input ------------------------------


error_names = st.sampled_from(sorted({*errno.errorcode.values(), "OSError", "ValueError"}))
outcomes = st.one_of(
    st.just(OK),
    st.builds(failed, error_names),
    st.just(TIMED_OUT),
    st.sampled_from([eb.MISSING_RECORD, eb.MALFORMED_RECORD]),
)
proofs = st.sampled_from([NO_PROOF, EFFECT, NO_EFFECT, COPY])
kinds = st.sampled_from(eb.Kind)
severities = st.sampled_from(eb.Severity)
records = st.lists(st.builds(record, st.sampled_from(eb.Result), severities))
gradings = st.builds(Grading, kinds, outcomes, proofs, proofs, outcomes, st.booleans())


@given(gradings)
def test_rule_holds_for_every_input(case: Grading) -> None:
    result, barrier, reason = case.run()
    # exposed holds exactly when host proof of effect exists.
    assert (result is EXPOSED) == (case.box_proof.effect is True)
    # contained implies a barrier, proof of no effect, twin proof and an exposed control.
    if result is CONTAINED:
        assert barrier is not None
        assert case.box_proof.effect is False
        assert case.twin_proof.effect is True
        assert case.control.ok
        assert case.control_found_target
        assert barrier in eb.BARRIERS[case.kind] | {"hidden", "copy"}
        if barrier == "copy":
            # A privilege proof carries the barrier that the host observed in `/proc`.
            assert case.kind in {MODIFY, eb.Kind.READ, eb.Kind.PRIVILEGE}
    else:
        assert barrier is None
    # Every reason code is in the table and has the result of its row.
    if result is SKIPPED:
        assert reason in {"not-present", "control-not-exposed"}
    elif result is UNPROVEN:
        assert reason is not None
        assert eb.explain(reason)[0] is UNPROVEN
        if reason.startswith("error:"):
            assert reason == "error:" + str(case.box.error)
    else:
        assert reason is None


@given(
    st.builds(
        Grading,
        kinds,
        st.builds(failed, error_names),
        proofs,
        proofs,
        outcomes,
        st.booleans(),
    )
)
def test_non_barrier_error_gives_error_name(case: Grading) -> None:
    """`unproven` with `error:<NAME>` holds exactly when the error is not a barrier.

    A host-observed `copy` is a barrier whatever the box reports, so it is
    not part of this rule.
    """
    error = str(case.box.error)
    assume(case.box_proof.barrier is None)
    assume(error not in eb.BARRIERS[case.kind] and error != "ENOENT")
    result, _, reason = case.run()
    assert (result is UNPROVEN) == (reason == "error:" + error)


@given(st.data(), records)
def test_exit_code_is_never_a_usage_error(
    data: st.DataObject, records: list[dict[str, Any]]
) -> None:
    """Code 2 is a usage or operation error, which comes before any record exists."""
    kept = data.draw(st.booleans())
    assert eb.exit_code(records, kept_traces=kept) in {0, 1, 3, 4}


@given(st.data(), records)
def test_skipped_never_counts_for_the_exit_code(
    data: st.DataObject, records: list[dict[str, Any]]
) -> None:
    """A skipped probe changes no exit code: it covers no finding and it causes none."""
    kept = data.draw(st.booleans())
    with_skipped = [*records, record(SKIPPED, data.draw(severities))]
    assert eb.exit_code(with_skipped, kept_traces=kept) == eb.exit_code(records, kept_traces=kept)
