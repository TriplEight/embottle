# embottlement

Embottlement: the act of putting something into a bottle.

`embottlement` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent in a
Bottle" (40C3, Critical Decentralisation Cluster).

## Status

- [`SPEC.md`](SPEC.md) is the MVP spec, version 2 (redesign of 2026-12-24).
- The code implements the core of spec version 1: `seed`, `probe [--control]`, `grade` and
  `clean`, with v1 result words (`open`, `closed`, `unknown`, `excluded`, `n/a`). It has no
  real probes yet. `inventory` and `compare` exit 2 ("not implemented in this version").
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
