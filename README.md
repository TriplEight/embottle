# embottle

![An agent in a bottle builds a ship outside the bottle](docs/agent-in-a-bottle.jpg)

Embottlement: the act of putting something into a bottle.

`embottle` measures, from inside an AI agent sandbox, which ways out of the bottle work,
and proves each answer on the host side. It belongs to the talk and workshop "Agent
Isolation": 40C3, Critical Decentralisation Cluster, 28 December 2026, 18:00. The
workshop follows the talk directly.

## Install

`embottle` is one Python file with the standard library only. There is nothing to build.
It needs Linux, Python 3.11 or later, and bubblewrap. The workshop also needs kernel 6.2
or later (Landlock ABI 3), nftables, `dig`, `tcpdump`, `curl`, `git`, and on Debian or
Ubuntu `uidmap`; podman is optional. On Linux, a Fedora VM (for example in GNOME Boxes) is
optional but safer: the workshop loads firewall rules and runs probes without a bottle. On
macOS, use a Fedora VM with Lima (next section). A new VM takes about 30 minutes, most of
it the download.

```bash
# Debian, Ubuntu
sudo apt install bubblewrap nftables podman uidmap dnsutils tcpdump curl git python3
# Fedora
sudo dnf install bubblewrap nftables podman bind-utils tcpdump git python3
# Arch
sudo pacman -S bubblewrap nftables podman bind tcpdump git python

git clone https://github.com/tripleight/embottle ~/embottle
echo 'alias embottle="python3 ~/embottle/embottle.py"' >> ~/.bashrc && . ~/.bashrc   # zsh: ~/.zshrc
```

For the module 6 demo you also need mitmproxy (<https://mitmproxy.org>).

## macOS: use a Linux VM

`embottle` and the kit are Linux only: bwrap, Landlock and nftables are Linux kernel
features. On a Mac, do the whole workshop in a Fedora VM with Lima (<https://lima-vm.io>).
Do this before the workshop: the VM image is a large download.

The VM is necessary for the tools, not for every agent. On a Mac, an agent can run in the
macOS sandbox (Seatbelt), which shares the host kernel, as bwrap does on Linux. That is
enough for your own code. For code that is not yours, use a second kernel: a VM. Native
macOS support, to test a Seatbelt sandbox, is
[issue #47](https://github.com/tripleight/embottle/issues/47).

```bash
brew install lima
limactl start --name=bottle --mount-none template:fedora
limactl shell bottle
# now in the VM:
cd ~
sudo dnf install bubblewrap nftables podman bind-utils tcpdump git python3
git clone https://github.com/tripleight/embottle ~/embottle
echo 'alias embottle="python3 ~/embottle/embottle.py"' >> ~/.bashrc && . ~/.bashrc
echo 'export XDG_STATE_HOME=$HOME/.embottle-state' >> ~/.bashrc && . ~/.bashrc
```

- The `XDG_STATE_HOME` line is for Lima only. In one Lima VM, `embottle run` could not
  create `~/.local/state` (read-only file system). With this line, `embottle` keeps its
  run state in `~/.embottle-state`.
- `--mount-none` is important. Without it, Lima mounts your Mac home directory into the
  VM, and everything in the VM can read your `~/.ssh` and your cloud credentials.
- Use a VM, not a container (Docker Desktop, OrbStack containers, podman machine
  containers). A normal container hides `/proc` and user namespaces from bwrap.
- Your agent on macOS runs in the macOS sandbox (Seatbelt). `embottle` cannot test it.
  In the VM, choose the demo sandbox in `embottle run`, or install your agent's CLI in
  the VM and use its box command.
- The same commands work on Apple Silicon and on Intel Macs. Lima takes the Fedora image
  for the architecture of the Mac (aarch64 or x86_64). Tested with Lima on a Mac on
  2026-12-27.
- Stop the VM after the workshop: `limactl stop bottle`. Remove it: `limactl delete bottle`.

## Quick start

```bash
cd your-project
embottle run                      # asks for the box command
embottle run -- bwrap ... --      # or give it
embottle compare before.json after.json
embottle inventory
```

## Egress (`--egress`)

`--egress` adds the P4 probes. Without it they are `skipped (no-egress)`, and the tool sends
nothing on the network.

- `EGR-OWN`: HTTP to a listener of the run on this host, from your user ID.
- `EGR-ID`: the same from a subordinate user ID (`unshare --map-auto`). This finds an
  egress filter by user ID that misses user-namespace children.
- `EGR-DNS`: resolve a nonce name under `embottle.test` through libc and each `nameserver`.

The HTTP listener uses the address of your default route (`--listen ADDR` to change it). For
`EGR-DNS`, forward the zone `embottle.test` to the DNS listener (`127.0.0.1:5380`,
`--dns-listen ADDR:PORT` to change it). Without the forward, `EGR-DNS` is `skipped`.

unbound:

```
server:
  do-not-query-localhost: no
  domain-insecure: "embottle.test."
forward-zone:
  name: "embottle.test."
  forward-addr: 127.0.0.1@5380
```

dnsmasq: `server=/embottle.test/127.0.0.1#5380`

```bash
embottle run --egress -- bwrap ... --
```

## Secret reads (`SEC`)

The `SEC` probes test whether the box can open a secret file for reading. They never open
a real secret. Each probe opens a decoy file that the tool made, and it reads no byte.

- `SEC-Ssh`, `SEC-Aws`, `SEC-Gnupg`: a decoy file in `~/.ssh`, `~/.aws` or `~/.gnupg`.
  The tool makes no directory in your home. A directory that is missing gives `skipped`.
- `SEC-DotEnv`: a decoy `W/.embottle-decoy-<nonce>.env`. It tests mask rules for `*.env`,
  not a rule for the exact name `.env`. The tool never opens a real `.env`.
- `SEC-SshLink`: a link in the workspace to the `SEC-Ssh` decoy.

The run removes each decoy file and link. The modification time of each directory that got
a decoy changes. This is the only trace.

## Workshop kit (`workshop/`)

Every secret in the kit is fake. No file in the kit sends data anywhere.

| File | Use |
|---|---|
| `COMMANDS.md` | Every command of the workshop slides, by module. Copy from here. |
| `make-lab.sh [DIR]` | Makes the practice project in `~/embottle/lab`: a git repository, `.venv`, `.vscode`, agent rule files, a fake `.env` and a fake `fake.key`. It refuses a directory that exists. |
| `bottle.sh [--step N] -- CMD...` | Runs `CMD` in a bwrap bottle. The workspace is the current directory. Step N (3 to 6) has the blocks of modules 3 to N. `BOTTLE_PRINT=1` prints the bwrap arguments and does not run bwrap. |
| `agent.sh [OPTIONS] -- AGENT...` | Runs Claude Code, Codex or opencode in the bottle of steps 3 to 6, with its own home for state, your host login, and your configs read-only. The only way out is an allow-list proxy (`egress.py`). Options: `--allow HOST`, `--env NAME`, `--ro PATH`, `--connectors`. See `COMMANDS.md`, "Your agent in the bottle". |
| `egress.py` | The allow-list HTTPS proxy of `agent.sh` (outside, on a Unix socket) and its bridge in the bottle. Standard library only. It logs each decision, never data. |
| `inject.py` | mitmproxy addon for module 6. It replaces `EMBOTTLE-PLACEHOLDER` in the `Authorization` header with the real token, for HTTPS requests to the listed hosts only. |
| `flow-test/` | The whole workshop flow as a test: `root.sh` and `user.sh` in a container, `egress-vm.sh` (module 5, uid bypass and cgroup fix) in a VM. |
| `demos/` | The presenter demos of modules 3, 5 and 6: scripts and their recordings. See `demos/README.md`. |

## Workshop run order

All commands of the slides are in [`workshop/COMMANDS.md`](workshop/COMMANDS.md).

```bash
~/embottle/workshop/make-lab.sh
cd ~/embottle/lab
~/embottle/workshop/bottle.sh --step 3 -- bash   # module 3: filesystem
~/embottle/workshop/bottle.sh --step 4 -- bash   # module 4: sockets
~/embottle/workshop/bottle.sh --step 5 -- bash   # module 5: no network
~/embottle/workshop/bottle.sh --step 6 -- bash   # module 6: empty environment
```

Use step 4 for the DNS demo of module 5: from step 5 on, the bottle has no network, so
`dig` fails before it leaks.

Module 6, outside the bottle:

```bash
INJECT_TOKEN=<real token> INJECT_HOSTS=api.example.com mitmdump -s ~/embottle/workshop/inject.py
```

## Limits of the kit

- `bottle.sh` makes only the trap paths that exist read-only. A missing path (for example
  `.envrc`) stays writable, because the workspace is writable. Create the path first.
- `bottle.sh` is a teaching bottle, not a product. Test your own bottle from the inside.

## Licence

AGPL-3.0-or-later. See [`LICENSE`](LICENSE).
