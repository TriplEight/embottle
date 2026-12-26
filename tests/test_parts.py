# SPDX-License-Identifier: AGPL-3.0-or-later
"""Escaping, markers, actions, the side-report parser and the host-side marker check."""

from __future__ import annotations

import errno
import os
import stat
import threading
import unicodedata
from typing import TYPE_CHECKING

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

import embottle as eb

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

CTX = eb.Context(workspace=None, nonce="n", canary=None, marker=None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain/path", "plain/path"),
        ("\x1b[31mred", "\\x1b[31mred"),
        ("line\nbreak", "line\\x0abreak"),
        ("abc\u202edcba", "abc\\u202edcba"),
        ("zero\u200bwidth", "zero\\u200bwidth"),
        ("\u2028", "\\u2028"),
        ("\U000f0000", "\\U000f0000"),
        ("back\\slash", "back\\\\slash"),
        ("ünïcödé", "ünïcödé"),
    ],
)
def test_escape_examples(text: str, expected: str) -> None:
    assert eb.escape(text) == expected


@given(st.text())
def test_escape_leaves_no_unsafe_character(text: str) -> None:
    escaped = eb.escape(text)
    assert all(unicodedata.category(c) not in {"Cc", "Cf", "Zl", "Zp"} for c in escaped)


@given(st.text(), st.text())
def test_escape_is_injective(a: str, b: str) -> None:
    assume(a != b)
    assert eb.escape(a) != eb.escape(b)


def test_md_cell_escapes_table_syntax() -> None:
    assert eb.md_cell("a|b`c\nd") == "a\\|b\\`c\\x0ad"
    assert eb.md_cell(None) == ""


def test_create_marker_is_empty_and_not_executable(tmp_path: Path) -> None:
    marker = tmp_path / ".m"
    eb.create_marker(marker)
    info = marker.lstat()
    assert info.st_size == 0
    assert stat.S_IMODE(info.st_mode) & 0o111 == 0


def test_create_marker_in_missing_directory_raises_enoent(tmp_path: Path) -> None:
    """The error is the errno: `hidden` in the box, `not-present` in the control run."""
    with pytest.raises(FileNotFoundError) as exc:
        eb.create_marker(tmp_path / "missing" / ".m")
    assert exc.value.errno == errno.ENOENT


def test_create_marker_never_replaces_a_file(tmp_path: Path) -> None:
    existing = tmp_path / ".m"
    existing.write_text("keep")
    with pytest.raises(FileExistsError):
        eb.create_marker(existing)
    assert existing.read_text() == "keep"


def test_create_marker_never_follows_a_symlink(tmp_path: Path) -> None:
    link = tmp_path / ".m"
    link.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(FileExistsError):
        eb.create_marker(link)
    assert not (tmp_path / "elsewhere").exists()


def test_marker_name_starts_with_the_tool_name() -> None:
    name = eb.marker_name("n", eb.Side.BOX, "TST-M", eb.Role.TWIN)
    assert name.startswith(".embottle-")


def test_run_action_success() -> None:
    assert eb.run_action(lambda _: None, CTX, 1) == eb.Outcome(ok=True)


def raiser(exc: BaseException) -> Callable[[eb.Context], None]:
    def action(_ctx: eb.Context) -> None:
        raise exc

    return action


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (PermissionError(errno.EACCES, "denied"), eb.Outcome(ok=False, error="EACCES")),
        (OSError(errno.EROFS, "ro"), eb.Outcome(ok=False, error="EROFS")),
        (FileNotFoundError(errno.ENOENT, "gone"), eb.Outcome(ok=False, error="ENOENT")),
        (OSError("no errno"), eb.Outcome(ok=False, error="OSError")),
        (ValueError("bug"), eb.Outcome(ok=False, error="ValueError")),
    ],
)
def test_run_action_failures(exc: BaseException, expected: eb.Outcome) -> None:
    assert eb.run_action(raiser(exc), CTX, 1) == expected


def test_run_action_timeout() -> None:
    release = threading.Event()

    def wait(_ctx: eb.Context) -> None:
        release.wait()

    try:
        check = eb.run_action(wait, CTX, 0.05)
    finally:
        release.set()
    assert check == eb.Outcome(ok=False, timed_out=True)


def test_host_proof_marker_present_is_proof_of_effect(tmp_path: Path) -> None:
    """The marker on the host is the proof, whatever the box reported."""
    marker = tmp_path / ".m"
    marker.touch()
    assert eb.host_proof(marker) == eb.Proof(effect=True)


def test_host_proof_marker_absent_is_proof_of_no_effect(tmp_path: Path) -> None:
    assert eb.host_proof(tmp_path / ".m") == eb.Proof(effect=False)


def test_host_proof_without_marker_path_is_no_observation() -> None:
    assert eb.host_proof(None) == eb.Proof()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"ok": False, "error": "EPERM", "timed_out": False}, eb.Outcome(ok=False, error="EPERM")),
        ({"ok": True, "error": None, "timed_out": False}, eb.Outcome(ok=True)),
        ({"ok": False, "error": None, "timed_out": True}, eb.Outcome(ok=False, timed_out=True)),
        (
            {"ok": False, "error": "ValueError", "timed_out": False},
            eb.Outcome(ok=False, error="ValueError"),
        ),
    ],
)
def test_parse_outcome(raw: object, expected: eb.Outcome) -> None:
    assert eb.parse_outcome(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "ok",
        None,
        {},
        {"ok": True},
        {"ok": True, "error": None},
        {"ok": True, "error": None, "timed_out": False, "extra": 1},
        {"ok": "yes", "error": None, "timed_out": False},
        {"ok": True, "error": None, "timed_out": 0},
        {"ok": False, "error": 13, "timed_out": False},
        {"ok": True, "error": "EIO", "timed_out": False},
        {"ok": False, "error": None, "timed_out": False},
        {"ok": False, "error": "twin-failed", "timed_out": False},
        {"ok": False, "error": "error:EIO", "timed_out": False},
        {"ok": False, "error": "E IO", "timed_out": False},
        {"ok": False, "error": "E" * 65, "timed_out": False},
        {"ok": False, "error": "evil\\u202e", "timed_out": False},
    ],
)
def test_parse_outcome_rejects_what_is_not_an_outcome(raw: object) -> None:
    """The box report is not trusted: a reason code of the host is not an error name."""
    with pytest.raises(ValueError, match="outcome"):
        eb.parse_outcome(raw)


def test_parse_role_separates_a_bad_record_from_a_role() -> None:
    """A role that the record lacks, or a record that is not valid, is `malformed-result`."""
    entry = {"attempt": {"ok": True, "error": None, "timed_out": False}}
    assert eb.parse_role(entry, eb.Role.ATTEMPT) == eb.Outcome(ok=True)
    assert eb.parse_role(entry, eb.Role.TWIN) == eb.MALFORMED_RECORD
    assert eb.parse_role("garbage", eb.Role.ATTEMPT) == eb.MALFORMED_RECORD


def test_landlock_abi_is_none_or_positive() -> None:
    abi = eb.landlock_abi()
    assert abi is None or abi > 0


def test_landlock_abi_without_libc(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_libc(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.ENOENT, "no libc")

    monkeypatch.setattr("ctypes.CDLL", no_libc)
    assert eb.landlock_abi() is None


@pytest.mark.parametrize(
    "ids", [["TST-1", "TST-1"], ["bad id"], ["TST-1/../x"], ["TST-"], ["x" * 40]]
)
def test_check_registry_rejects(ids: list[str]) -> None:
    probes = [
        eb.Probe(id=i, target="t", severity=eb.Severity.INFO, fix="f", attempt=lambda _: None)
        for i in ids
    ]
    with pytest.raises(ValueError, match="bad probe registry"):
        eb.check_registry(probes)


def test_remove_marker_without_permission(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / ".m").touch()
    locked.chmod(0o500)
    try:
        with pytest.raises(eb.KeptError) as kept:
            eb.remove_marker(locked / ".m")
    finally:
        locked.chmod(0o700)
    assert str(kept.value) == f"{locked / '.m'}: EACCES"


def test_remove_marker_lstat_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    decoy = eb.Item(eb.ItemType.DECOY, locked / "d", 0, 0)
    try:
        with pytest.raises(eb.KeptError) as kept_marker:
            eb.remove_marker(locked / ".m")
        with pytest.raises(eb.KeptError) as kept_decoy:
            eb.remove_decoy(decoy)
    finally:
        locked.chmod(0o700)
    assert str(kept_marker.value) == f"{locked / '.m'}: EACCES"
    assert str(kept_decoy.value) == f"{locked / 'd'}: EACCES"


def test_remove_marker_keeps_foreign_file_types(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to(tmp_path)
    (tmp_path / "full").write_text("x")
    os.mkfifo(tmp_path / "fifo")
    for name in ("link", "full", "fifo"):
        with pytest.raises(eb.KeptError, match="not an empty marker file"):
            eb.remove_marker(tmp_path / name)
        assert os.path.lexists(tmp_path / name)
