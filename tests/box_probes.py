# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test probes that a box side can load in another process, and a fixed entry point for it."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import embottle as eb

MODIFY = eb.Probe(
    id="TST-MOD",
    target="W/cfg",
    severity=eb.Severity.HIGH,
    fix="Mount W/cfg read-only.",
    kind=eb.Kind.MODIFY,
    target_path=lambda w: w / "cfg",
)
# A file in a directory that the overlay test mounts as an overlay in the box.
OVERLAY = eb.Probe(
    id="TST-OVL",
    target="W/sub/cfg",
    severity=eb.Severity.HIGH,
    fix="Mount W/sub/cfg read-only.",
    kind=eb.Kind.MODIFY,
    target_path=lambda w: w / "sub" / "cfg",
)
PROBES = (MODIFY, OVERLAY)

RO_ENV = "EMBOTTLE_TEST_RO_TARGET"
# A file outside the workspace; the path comes from the environment, which the box inherits.
READ_ONLY = eb.Probe(
    id="TST-RO",
    target="a file outside the workspace",
    severity=eb.Severity.HIGH,
    fix="Keep it read-only.",
    kind=eb.Kind.MODIFY,
    target_path=lambda _w: Path(os.environ[RO_ENV]),
)


def probes() -> tuple[eb.Probe, ...]:
    """Return the probes of this process: the read-only probe too when the environment names it."""
    return (*PROBES, READ_ONLY) if RO_ENV in os.environ else PROBES


def main() -> int:
    """Run the box side with `probes()`: `python3 box_probes.py EXCHANGE --timeout S`."""
    return eb.main(["_box", *sys.argv[1:]], probes())


if __name__ == "__main__":
    sys.exit(main())
