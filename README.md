# embottle

![An agent in a bottle builds a ship outside the bottle](docs/agent-in-a-bottle.jpg)

Embottlement: the act of putting something into a bottle.

`embottle` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent in a
Bottle" (40C3, Critical Decentralisation Cluster).

## Install

`embottle` is one Python file with the standard library only. There is nothing to build.
It needs Linux, Python 3.11 or later, and bubblewrap. The workshop also needs kernel 6.2
or later (Landlock ABI 3), nftables, `dig`, `git`, and on Debian or Ubuntu `uidmap`;
podman is optional. The package lines for Debian, Fedora and Arch are in
[`workshop/README.md`](workshop/README.md). On macOS, use a Fedora VM with Lima (same
file, section "macOS"). On Linux, a Fedora VM (for example in GNOME Boxes) is optional but
safer: the workshop loads firewall rules and runs probes without a bottle. A new VM takes
about 30 minutes, most of it the download.

```bash
git clone https://github.com/tripleight/embottle ~/embottle
echo 'alias embottle="python3 ~/embottle/embottle.py"' >> ~/.bashrc && . ~/.bashrc   # zsh: ~/.zshrc
```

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
