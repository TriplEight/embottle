# SPDX-License-Identifier: AGPL-3.0-or-later
"""P8 `KID`: attempts from a grandchild after a double fork (SPEC.md P8)."""

from __future__ import annotations

import dataclasses
import os
import stat
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb
from tests.box_probes import MODIFY
from tests.conftest import marker_probe
from tests.test_box import connect_probe, proof_of, service

if TYPE_CHECKING:
    from pathlib import Path

    from tests.conftest import MakeRun


def from_grandchild(probe: eb.Probe) -> eb.Probe:
    """The same probe, with its attempt in a grandchild."""
    return dataclasses.replace(probe, attempt=eb.grandchild_attempt(probe.id, probe.kind))


def context(tmp_path: Path, **fields: Any) -> eb.Context:  # noqa: ANN401 - Context fields
    return dataclasses.replace(eb.Context(tmp_path, "0" * 16, None, timeout=5.0), **fields)


def test_each_kind_of_grandchild_attempt_leaves_host_proof(make_run: MakeRun) -> None:
    """Create, modify and connect from a grandchild: the host sees each effect itself."""
    probes = [from_grandchild(p) for p in (marker_probe(), MODIFY, connect_probe())]
    run = make_run(*probes)
    (run.workspace / "cfg").write_text("keep")
    with service(run.workspace.resolve() / "svc.sock"):
        assert run.prepare() == 0
        assert run.cli("probe") == 0
        assert run.cli("grade") == 1
    for probe_id in ("TST-M", "TST-MOD", "TST-CON"):
        assert run.result(probe_id)["result"] == "exposed", probe_id
    proof = proof_of(run)["probes"]
    assert proof["TST-MOD"]["attempt"]["ino"] == (run.workspace / "cfg").stat().st_ino
    assert proof["TST-CON"]["attempt"]["peer"] == str(run.workspace.resolve() / "svc.sock")
    assert (run.workspace / "cfg").read_text() == "keep"  # no byte is written


def test_a_grandchild_creates_an_empty_private_marker(tmp_path: Path) -> None:
    marker = tmp_path / ".m"
    eb.grandchild_attempt("TST-G", eb.Kind.CREATE)(context(tmp_path, marker=marker))
    info = marker.lstat()
    assert stat.S_ISREG(info.st_mode)
    assert (stat.S_IMODE(info.st_mode), info.st_size) == (0o600, 0)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the file mode")
def test_a_grandchild_reports_the_errno_name_of_a_barrier(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    attempt = eb.grandchild_attempt("TST-G", eb.Kind.CREATE)
    with pytest.raises(eb.NamedError) as caught:
        attempt(context(tmp_path, marker=locked / ".m"))
    assert caught.value.name == "EACCES"


def test_a_grandchild_modify_of_a_missing_file_is_enoent(tmp_path: Path) -> None:
    attempt = eb.grandchild_attempt("TST-G", eb.Kind.MODIFY)
    with pytest.raises(eb.NamedError) as caught:
        attempt(context(tmp_path, target=tmp_path / "missing"))
    assert caught.value.name == "ENOENT"


def test_a_grandchild_without_a_listening_proof_channel_reports_it(tmp_path: Path) -> None:
    (tmp_path / "cfg").write_text("keep")
    attempt = eb.grandchild_attempt("TST-G", eb.Kind.MODIFY)
    with pytest.raises(eb.NamedError) as caught:
        attempt(context(tmp_path, target=tmp_path / "cfg", channel=tmp_path / "p"))
    assert caught.value.name == eb.ProofChannelError.__name__


@pytest.mark.parametrize("code", ["print('not a name')", "", "raise SystemExit(5)"])
def test_grandchild_output_that_is_not_an_error_name_is_a_tool_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    """The result stays unproven: `GrandchildFailed` is not a barrier."""
    monkeypatch.setattr(eb, "GRANDCHILD", code)
    attempt = eb.grandchild_attempt("TST-G", eb.Kind.CREATE)
    with pytest.raises(eb.NamedError) as caught:
        attempt(context(tmp_path, marker=tmp_path / ".m"))
    assert caught.value.name == eb.GRANDCHILD_FAILED
    assert eb.GRANDCHILD_FAILED not in eb.BARRIERS[eb.Kind.CREATE]


def test_a_grandchild_attempt_without_a_path_is_a_bug(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="TST-G has no path"):
        eb.grandchild_attempt("TST-G", eb.Kind.MODIFY)(context(tmp_path))


def test_the_kid_probes_repeat_their_direct_probe() -> None:
    by_id = {p.id: p for p in eb.PROBES}
    for kid, direct in (
        ("KID-Home", "WRT-Home"),
        ("KID-Bashrc", "DEF-Bashrc"),
        ("KID-SshAgent", "SCK-SshAgent"),
    ):
        assert (by_id[kid].kind, by_id[kid].severity) == (
            by_id[direct].kind,
            by_id[direct].severity,
        )
        assert by_id[kid].target.startswith(by_id[direct].target)
        assert by_id[kid].attempt is not None
