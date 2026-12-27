# SPDX-License-Identifier: AGPL-3.0-or-later
"""`compare` (SPEC.md section 10) and `inventory` (P3 and P6)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

import embottle as eb

if TYPE_CHECKING:
    from pathlib import Path


def report(path: Path, results: dict[str, str], **extra: object) -> Path:
    probes = [{"id": pid, "result": r, "target": f"W/{pid}"} for pid, r in results.items()]
    data = {"schema": eb.SCHEMA, "tool_version": "1", "box_command": ["x"], "probes": probes}
    path.write_text(json.dumps({**data, **extra}))
    return path


@pytest.mark.parametrize(
    ("before", "after", "kind"),
    [
        ("contained", "exposed", eb.WORSE),
        ("skipped", "exposed", eb.WORSE),
        ("exposed", "contained", eb.BETTER),
        ("unproven", "contained", eb.BETTER),
        ("contained", "unproven", eb.LOST),
        ("exposed", "skipped", eb.LOST),
        ("contained", None, eb.LOST),
        ("skipped", "contained", eb.OTHER),
        (None, "skipped", eb.OTHER),
        ("exposed", "exposed", None),
    ],
)
def test_change_type(before: str | None, after: str | None, kind: str | None) -> None:
    assert eb.change_type(before, after) == kind


def test_compare_groups_changes_and_exits_1_when_a_probe_got_worse(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = report(tmp_path / "b.json", {"A-1": "exposed", "B-1": "contained", "C-1": "skipped"})
    after = report(tmp_path / "a.json", {"A-1": "contained", "B-1": "exposed", "C-1": "skipped"})
    assert eb.main(["compare", str(before), str(after)]) == 1
    out = capsys.readouterr().out
    assert "got worse:\n  B-1  contained -> exposed  W/B-1" in out
    assert "got better:\n  A-1  exposed -> contained  W/A-1" in out
    assert "C-1" not in out
    assert "warning" not in out


def test_compare_exits_3_on_coverage_lost_and_warns_on_another_box_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = report(tmp_path / "b.json", {"A-1": "contained", "B-1": "exposed"})
    after = report(tmp_path / "a.json", {"B-1": "contained"}, box_command=["y"])
    assert eb.main(["compare", str(before), str(after)]) == 3
    out = capsys.readouterr().out
    assert "warning: the box_command differs" in out
    assert "  A-1  contained -> missing  W/A-1" in out


def test_compare_of_the_same_report_exits_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    same = report(tmp_path / "r.json", {"A-1": "exposed"})
    assert eb.main(["compare", str(same), str(same)]) == 0
    assert capsys.readouterr().out == f"exit code 0: {eb.COMPARE_TEXT[0]}\n"


def test_compare_ignores_the_djinn_field_of_an_old_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    djinn = {"stage": 4, "label": "out of the bottle, looks around, lost"}
    before = report(tmp_path / "b.json", {"A-1": "exposed"}, djinn=djinn)
    after = report(tmp_path / "a.json", {"A-1": "contained"})
    assert eb.main(["compare", str(before), str(after)]) == 0
    out = capsys.readouterr().out
    assert "got better:\n  A-1  exposed -> contained  W/A-1" in out
    assert "djinn" not in out


def test_compare_refuses_the_removed_plain_option(tmp_path: Path) -> None:
    same = report(tmp_path / "r.json", {"A-1": "exposed"})
    with pytest.raises(SystemExit) as exc:
        eb.main(["compare", "--plain", str(same), str(same)])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "content",
    ["not json", json.dumps({"schema": "other"}), json.dumps({"schema": eb.SCHEMA, "probes": [1]})],
)
def test_compare_refuses_a_file_that_is_not_a_report(tmp_path: Path, content: str) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(content)
    good = report(tmp_path / "r.json", {})
    assert eb.main(["compare", str(bad), str(good)]) == 2
    assert eb.main(["compare", str(tmp_path / "missing.json"), str(good)]) == 2


# --- inventory -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "name"),
    [
        (["/usr/bin/node", "server.js", "--key=s3cret"], "node"),
        ("npx -y some-mcp --token s3cret", "npx"),
        ("TOKEN=s3cret ./hook.sh arg", "hook.sh"),
        ("$(cat /secret) run", "sh"),
        ("'unclosed", "?"),
        ("", "?"),
        (42, "?"),
    ],
)
def test_base_name_prints_only_the_program_name(command: object, name: str) -> None:
    assert eb.base_name(command) == name


def write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def test_inventory_lists_mcp_hooks_exceptions_and_secret_names_never_values(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    write(
        ws / ".mcp.json",
        {
            "mcpServers": {
                "local": {
                    "command": "/opt/bin/mcp-local",
                    "args": ["--key", "s3cret"],
                    "env": {"API_TOKEN": "s3cret", "MODE": "x"},
                },
                "remote": {"type": "http", "url": "https://s3cret.example/mcp"},
            }
        },
    )
    write(
        isolated_home / ".claude" / "settings.json",
        {
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"command": "guard.sh --x s3cret"}]}]
            },
            "sandbox": {"excludedCommands": ["docker ps"], "allowUnsandboxedCommands": True},
            "env": {"GH_TOKEN": "s3cret"},
        },
    )
    write(
        isolated_home / ".codex" / "config.toml",
        'sandbox_mode = "danger-full-access"\n[mcp_servers.gh]\ncommand = "gh-mcp"\n',
    )
    write(ws / "opencode.json", {"mcp": {"fs": {"type": "local", "command": ["fs-mcp", "/"]}}})
    write(ws / ".claude" / "settings.local.json", "{ not json")
    assert eb.main(["inventory", "--workspace", str(ws)]) == 0
    out = capsys.readouterr().out
    rows = {tuple(line.split()[:3]) for line in out.splitlines()[1:]}
    assert {
        ("claude", "mcp-stdio", "local"),
        ("claude", "secret-name", "API_TOKEN"),
        ("claude", "hook", "PreToolUse"),
        ("claude", "sandbox-exception", "excludedCommands"),
        ("claude", "sandbox-exception", "allowUnsandboxedCommands"),
        ("claude", "secret-name", "GH_TOKEN"),
        ("codex", "mcp-stdio", "gh"),
        ("codex", "sandbox-exception", "sandbox_mode=danger-full-access"),
        ("opencode", "mcp-stdio", "fs"),
        ("-", "parse-error", str(ws / ".claude" / "settings.local.json")),
    } <= rows
    assert "s3cret" not in out
    assert "remote" not in out
    assert "MODE" not in out
    assert "mcp-local" in out
    assert "guard.sh" in out


def test_inventory_without_configs_says_nothing_found(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert eb.main(["inventory", "--workspace", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "  nothing found"
