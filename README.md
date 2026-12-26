# embottle

Embottlement: the act of putting something into a bottle.

`embottle` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent in a
Bottle" (40C3, Critical Decentralisation Cluster).

## Status

- [`SPEC.md`](SPEC.md) is the MVP spec, version 2 (redesign of 2026-12-24).
- The core of spec version 2 is built: `run`, `prepare`, `probe`, `grade` and `clean`, the
  result model (`exposed`, `contained`, `unproven`, `skipped`, with reason codes), the proof
  channel and the reports. It has no real probes yet. `inventory` and `compare` exit 2
  ("not implemented in this version"). The record of the build is in
  [`docs/done/feature-core.md`](docs/done/feature-core.md).

## Development

Requirements: Linux, Python ≥ 3.11, [`uv`](https://docs.astral.sh/uv/), `make`, `prek`.

```bash
uv sync --frozen
make check   # ruff, ruff format --check, mypy
make test    # pytest
```

Project terms: [`CONTEXT.md`](CONTEXT.md). Decisions: [`docs/reference/adr/`](docs/reference/adr/).

## Licence

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
