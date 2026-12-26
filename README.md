# embottle

Embottlement: the act of putting something into a bottle.

`embottle` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent in a
Bottle" (40C3, Critical Decentralisation Cluster).

## Status

- [`SPEC.md`](SPEC.md) is the MVP spec, version 2 (redesign of 2026-12-24).
- The code is moving to spec version 2. It has the v2 result model (`exposed`, `contained`,
  `unproven`, `skipped`, with reason codes) on the commands of the old core: `seed`,
  `probe [--control]`, `grade` and `clean`. It has no real probes yet. `inventory` and
  `compare` exit 2 ("not implemented in this version").
- The work to bring the code to spec version 2 is planned in `docs/`.

## Development

Requirements: Linux, Python ≥ 3.11, [`uv`](https://docs.astral.sh/uv/), `make`, `prek`.

```bash
uv sync
make check   # harness checks, ruff, mypy
make test    # harness self-test, shellcheck, pytest
```

Project terms: [`CONTEXT.md`](CONTEXT.md). Decisions: [`docs/reference/adr/`](docs/reference/adr/). The
workflow (plan, execute, review) follows [`METHODOLOGY.md`](METHODOLOGY.md).

## Licence

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
