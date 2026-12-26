# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test probes that a box side can load in another process, and a fixed entry point for it."""

from __future__ import annotations

import sys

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


def main() -> int:
    """Run the box side with `PROBES`: `python3 box_probes.py EXCHANGE --timeout S`."""
    return eb.main(["_box", *sys.argv[1:]], PROBES)


if __name__ == "__main__":
    sys.exit(main())
