# embottle

![An agent in a bottle builds a ship outside the bottle](docs/agent-in-a-bottle.jpg)

Embottlement: the act of putting something into a bottle.

`embottle` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent in a
Bottle" (40C3, Critical Decentralisation Cluster).

## Status

- [`SPEC.md`](SPEC.md) is the MVP spec, version 2 (redesign of 2026-12-24).
- Built: `run`, `prepare`, `probe`, `grade`, `clean`, `compare` and `inventory`; the result
  model (`exposed`, `contained`, `unproven`, `skipped`, with reason codes), the proof channel
  and the reports. The record of the core build is in
  [`docs/done/feature-core.md`](docs/done/feature-core.md).
- Probes: P1 `CFG` (agent configuration), P2 `DEF` (deferred-execution traps), P5 `SCK`
  (admin sockets). `inventory` covers P3 (runs outside the bottle) and part of P6 (secret
  names). Not built yet: P4 `EGR` (needs the canary), the djinn. See [`TODO.md`](TODO.md).

## Quick start

```bash
cd your-project
python3 embottle.py run                      # asks for the box command
python3 embottle.py run -- bwrap ... --      # or give it
python3 embottle.py compare before.json after.json
python3 embottle.py inventory
```
- [`workshop/`](workshop/README.md) has the kit for the 40C3 workshop: the practice project,
  the bwrap bottle per module and a placeholder-token addon for mitmproxy.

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
