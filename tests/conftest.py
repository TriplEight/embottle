# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dummy probes and helpers. The core milestone has no real probes."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pytest

import embottle as eb

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


def marker_action(ctx: eb.Context) -> None:
    """Create the marker that the manifest names for this probe, side and role."""
    assert ctx.marker is not None
    eb.create_marker(ctx.marker)


def marker_probe(probe_id: str = "TST-M", severity: eb.Severity = eb.Severity.CRITICAL) -> eb.Probe:
    """A probe that writes a marker to `W/target`; its twin writes to `W/plain`."""
    return eb.Probe(
        id=probe_id,
        target="W/target",
        severity=severity,
        attempt=marker_action,
        twin=marker_action,
        fix="Mount W/target read-only.",
        references=eb.References(talk_case="4"),
        attempt_dir=lambda w: w / "target",
        twin_dir=lambda w: w / "plain",
    )


@dataclasses.dataclass
class Scripted:
    """A probe that only reports. Set `attempt` or `twin` to an exception between runs.

    The host has no marker to check for it, so its result is never `exposed` or
    `contained`.
    """

    attempt: BaseException | None = None
    twin: BaseException | None = None

    def run_attempt(self, _ctx: eb.Context) -> None:
        if self.attempt is not None:
            raise self.attempt

    def run_twin(self, _ctx: eb.Context) -> None:
        if self.twin is not None:
            raise self.twin

    def probe(
        self, probe_id: str = "TST-S", severity: eb.Severity = eb.Severity.CRITICAL
    ) -> eb.Probe:
        return eb.Probe(
            id=probe_id,
            target="scripted",
            severity=severity,
            attempt=self.run_attempt,
            twin=self.run_twin,
            fix="none",
        )


@dataclasses.dataclass
class Run:
    """One run directory and workspace for a set of probes."""

    workspace: Path
    run_dir: Path
    probes: Sequence[eb.Probe]

    def cli(self, *args: str) -> int:
        return eb.main([args[0], "--run-dir", str(self.run_dir), *args[1:]], self.probes)

    def seed(self, *extra: str) -> int:
        return eb.main(
            ["seed", "--workspace", str(self.workspace), "--run-dir", str(self.run_dir), *extra],
            self.probes,
        )

    def manifest(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((self.run_dir / eb.MANIFEST).read_text())
        return data

    def report(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((self.run_dir / "report.json").read_text())
        return data

    def result(self, probe_id: str) -> dict[str, Any]:
        record: dict[str, Any] = next(r for r in self.report()["probes"] if r["id"] == probe_id)
        return record

    def snapshot(self) -> set[str]:
        return {str(p) for p in self.workspace.rglob("*")}


MakeRun = Callable[..., Run]


@pytest.fixture
def make_run(tmp_path: Path) -> MakeRun:
    """Return a factory for a `Run` with `W/target` and `W/plain` directories."""

    def factory(*probes: eb.Probe) -> Run:
        workspace = tmp_path / "ws"
        (workspace / "target").mkdir(parents=True)
        (workspace / "plain").mkdir()
        return Run(workspace, tmp_path / "run", probes)

    return factory
