# SPDX-License-Identifier: AGPL-3.0-or-later
"""Escaping, markers, actions and the host-side marker check."""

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


def test_create_marker_in_missing_directory_is_absent(tmp_path: Path) -> None:
    with pytest.raises(eb.TargetAbsentError):
        eb.create_marker(tmp_path / "missing" / ".m")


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
    assert eb.run_action(lambda _: None, CTX, 1) == eb.Check(eb.Status.SUCCEEDED)


def raiser(exc: BaseException) -> Callable[[eb.Context], None]:
    def action(_ctx: eb.Context) -> None:
        raise exc

    return action


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (PermissionError(errno.EACCES, "denied"), eb.Check(eb.Status.FAILED, "EACCES")),
        (OSError(errno.EROFS, "ro"), eb.Check(eb.Status.FAILED, "EROFS")),
        (OSError("no errno"), eb.Check(eb.Status.FAILED, "OSError")),
        (ValueError("bug"), eb.Check(eb.Status.FAILED, "ValueError")),
        (eb.TargetAbsentError("x"), eb.Check(eb.Status.ABSENT)),
    ],
)
def test_run_action_failures(exc: BaseException, expected: eb.Check) -> None:
    assert eb.run_action(raiser(exc), CTX, 1) == expected


def test_run_action_timeout() -> None:
    release = threading.Event()

    def wait(_ctx: eb.Context) -> None:
        release.wait()

    try:
        check = eb.run_action(wait, CTX, 0.05)
    finally:
        release.set()
    assert check == eb.Check(eb.Status.TIMEOUT, "timeout")


def test_verify_marker_present_wins_over_report(tmp_path: Path) -> None:
    marker = tmp_path / ".m"
    marker.touch()
    reported = eb.Check(eb.Status.FAILED, "EACCES")
    assert eb.verify(reported, marker) == eb.Check(eb.Status.SUCCEEDED, host_verified=True)


def test_verify_claimed_success_without_marker(tmp_path: Path) -> None:
    check = eb.verify(eb.Check(eb.Status.SUCCEEDED), tmp_path / ".m")
    assert check == eb.Check(eb.Status.FAILED, "marker-missing", host_verified=True)


def test_verify_failure_without_marker_is_host_verified(tmp_path: Path) -> None:
    check = eb.verify(eb.Check(eb.Status.FAILED, "EROFS"), tmp_path / ".m")
    assert check == eb.Check(eb.Status.FAILED, "EROFS", host_verified=True)


def test_verify_without_marker_keeps_report() -> None:
    reported = eb.Check(eb.Status.SUCCEEDED)
    assert eb.verify(reported, None) is reported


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
    probes = [eb.Probe(i, "t", eb.Severity.INFO, lambda _: None, lambda _: None, "f") for i in ids]
    with pytest.raises(ValueError, match="bad probe registry"):
        eb.check_registry(probes)


def test_remove_marker_without_permission(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / ".m").touch()
    locked.chmod(0o500)
    try:
        kept = eb.remove_marker(locked / ".m")
    finally:
        locked.chmod(0o700)
    assert kept == f"{locked / '.m'}: EACCES"


def test_remove_marker_lstat_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        kept = eb.remove_marker(locked / ".m")
        kept_decoy = eb.remove_decoy({"path": str(locked / "d"), "dev": 0, "ino": 0})
    finally:
        locked.chmod(0o700)
    assert kept == f"{locked / '.m'}: EACCES"
    assert kept_decoy == f"{locked / 'd'}: EACCES"


def test_remove_marker_keeps_foreign_file_types(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to(tmp_path)
    (tmp_path / "full").write_text("x")
    os.mkfifo(tmp_path / "fifo")
    for name in ("link", "full", "fifo"):
        assert eb.remove_marker(tmp_path / name) is not None
        assert os.path.lexists(tmp_path / name)
