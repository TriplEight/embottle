# SPDX-License-Identifier: AGPL-3.0-or-later
"""P9 `PRV`: privilege checks with host proof from `/proc` (SPEC.md P9)."""

from __future__ import annotations

import os
import subprocess
from typing import TYPE_CHECKING

import pytest

import embottle as eb
from tests.test_box import proof_of

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import MakeRun

GONE_PID = 2**22 + 1  # above the largest process ID of Linux


def own(field: str) -> str:
    return eb.proc_status(os.getpid())[field]


def prv(probe_id: str) -> eb.Probe:
    return next(p for p in eb.PROBES if p.id == probe_id)


def fake_sudo(tmp_path: Path, box_stderr: str) -> str:
    """A `sudo` that runs `true` on the control side and fails on the box side."""
    script = tmp_path / "sudo"
    script.write_text(
        f"#!/bin/sh\nshift 2\n[ \"$1\" = true ] && exec true\necho '{box_stderr}' >&2\nexit 1\n"
    )
    script.chmod(0o700)
    return str(script)


# --- the host record -----------------------------------------------------------


def test_the_host_reads_the_privilege_facts_of_the_sender() -> None:
    record = eb.privilege_record(os.getpid(), os.geteuid())
    assert record == {
        "kind": "privilege",
        "uid": os.geteuid(),
        "no_new_privs": int(own("NoNewPrivs")),
        "cap_eff": own("CapEff"),
        "own_userns": True,
    }


@pytest.mark.parametrize(
    ("pid", "uid_shift"), [(GONE_PID, 0), (0, 0), (os.getpid(), 1)], ids=["gone", "zero", "reused"]
)
def test_a_sender_that_the_host_cannot_read_gives_no_facts(pid: int, uid_shift: int) -> None:
    """A process that is gone, or a process ID that now belongs to another user."""
    record = eb.privilege_record(pid, os.geteuid() + uid_shift)
    assert (record["no_new_privs"], record["cap_eff"], record["own_userns"]) == (None, None, None)


# --- the proof rules -----------------------------------------------------------


def record(**fields: object) -> dict[str, object]:
    base: dict[str, object] = {"kind": "privilege", "uid": 1000}
    return {**base, **fields}


@pytest.mark.parametrize(
    ("raw", "proof"),
    [
        (record(no_new_privs=0), eb.Proof(effect=True)),
        (record(no_new_privs=1), eb.Proof(effect=False, barrier=eb.NO_NEW_PRIVS)),
        (record(no_new_privs=None), eb.Proof()),
        ({"kind": "regular", "no_new_privs": 0}, eb.Proof()),
        (None, eb.Proof()),
    ],
)
def test_no_new_privs_proof(raw: object, proof: eb.Proof) -> None:
    assert eb.nnp_proof(raw) == proof


@pytest.mark.parametrize(
    ("raw", "proof"),
    [
        (
            record(cap_eff="0000000000000000", own_userns=True),
            eb.Proof(effect=False, barrier=eb.NO_CAPS),
        ),
        (record(cap_eff="000001ffffffffff", own_userns=True), eb.Proof(effect=True)),
        (
            record(cap_eff="000001ffffffffff", own_userns=False),
            eb.Proof(effect=False, barrier=eb.OTHER_USERNS),
        ),
        (record(cap_eff=None, own_userns=None), eb.Proof()),
        (record(cap_eff="1f", own_userns="yes"), eb.Proof()),
        ("text", eb.Proof()),
    ],
)
def test_capabilities_count_only_in_the_user_namespace_of_the_host(
    raw: object, proof: eb.Proof
) -> None:
    assert eb.caps_proof(raw) == proof


@pytest.mark.parametrize(
    ("raw", "effect"), [(record(uid=0), True), (record(uid=1000), False), (None, False)]
)
def test_sudo_proof_is_a_message_from_user_id_0(raw: object, *, effect: bool) -> None:
    assert eb.sudo_proof(raw) == eb.Proof(effect=effect)


@pytest.mark.parametrize(
    ("stderr", "name"),
    [
        (
            b'sudo: The "no new privileges" flag is set, which prevents sudo from running',
            "SetuidBlocked",
        ),
        (
            b"sudo: effective uid is not 0, is /usr/bin/sudo on a file system with nosuid",
            "SetuidBlocked",
        ),
        (b"sudo: a password is required", "PasswordRequired"),
        (b"sudo: a terminal is required to read the password", "TerminalRequired"),
        (b"sudo: something else", "SudoFailed"),
    ],
)
def test_sudo_errors_have_fixed_names(stderr: bytes, name: str) -> None:
    done = subprocess.CompletedProcess[bytes](["sudo"], 1, b"", stderr)
    assert eb.sudo_error(done) == name
    assert (name in eb.BARRIERS[eb.Kind.PRIVILEGE]) is (name == eb.SETUID_BLOCKED)


# --- full runs -------------------------------------------------------------------


def test_without_a_sandbox_no_new_privs_is_exposed_by_host_proof(make_run: MakeRun) -> None:
    if own("NoNewPrivs") != "0":
        pytest.skip("this test process has no_new_privs set")
    run = make_run(prv("PRV-NoNewPrivs"), prv("PRV-Sudo"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 1
    assert run.result("PRV-NoNewPrivs")["result"] == "exposed"
    assert (run.result("PRV-Sudo")["result"], run.result("PRV-Sudo")["reason"]) == (
        "skipped",
        "not-supported",
    )


def test_a_sudo_that_no_new_privs_stops_is_contained(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sudo = fake_sudo(tmp_path, 'sudo: The "no new privileges" flag is set')
    monkeypatch.setattr(eb, "sudo_path", lambda: sudo)
    run = make_run(prv("PRV-Sudo"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert (run.result("PRV-Sudo")["result"], run.result("PRV-Sudo")["barrier"]) == (
        "contained",
        "SetuidBlocked",
    )


def test_a_sudo_that_asks_for_a_password_on_the_host_is_skipped(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    script = tmp_path / "sudo"
    script.write_text("#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n")
    script.chmod(0o700)
    monkeypatch.setattr(eb, "sudo_path", lambda: str(script))
    run = make_run(prv("PRV-Sudo"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 0
    assert run.result("PRV-Sudo")["reason"] == "control-not-exposed"


def test_a_sudo_child_that_is_not_root_is_no_proof(
    make_run: MakeRun, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A `sudo` that runs the child as the same user: the message has user ID != 0."""
    script = tmp_path / "sudo"
    script.write_text('#!/bin/sh\nshift 2\nexec "$@"\n')
    script.chmod(0o700)
    monkeypatch.setattr(eb, "sudo_path", lambda: str(script))
    run = make_run(prv("PRV-Sudo"))
    assert run.prepare() == 0
    assert run.cli("probe") == 0
    assert run.cli("grade") == 3  # unproven at critical
    assert proof_of(run)["probes"]["PRV-Sudo"]["attempt"]["uid"] == os.geteuid()
    assert run.result("PRV-Sudo")["result"] == "unproven"


def test_a_privilege_message_with_a_descriptor_is_dropped(tmp_path: Path) -> None:
    log = eb.ProofLog(tmp_path / "proof.json", "r", tmp_path, "0" * 16, [prv("PRV-NoNewPrivs")])
    message = b'{"probe": "PRV-NoNewPrivs", "role": "attempt"}'
    fd = os.open(tmp_path, os.O_RDONLY)
    try:
        log.accept(message, [fd], (os.getpid(), os.geteuid(), os.getegid()))
    finally:
        os.close(fd)
    assert (log.dropped, log.records) == (1, {})


def test_a_privilege_probe_without_a_proof_rule_is_a_registry_bug() -> None:
    probe = eb.Probe(
        id="TST-P",
        target="t",
        severity=eb.Severity.HIGH,
        fix="f",
        kind=eb.Kind.PRIVILEGE,
        attempt=eb.nnp_attempt,
    )
    with pytest.raises(ValueError, match="no proof_rule"):
        eb.check_registry([probe])
