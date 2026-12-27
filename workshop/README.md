# Workshop kit: Agent in a Bottle

Files for the 40C3 workshop "Agent in a Bottle". You need Linux and the packages below.
Every secret in the kit is fake. No file in the kit sends data anywhere.

## Install

```bash
# Debian, Ubuntu
sudo apt install bubblewrap nftables podman uidmap dnsutils git python3
# Fedora
sudo dnf install bubblewrap nftables podman bind-utils git python3
# Arch
sudo pacman -S bubblewrap nftables podman bind git python

git clone https://github.com/tripleight/embottle ~/embottle
echo 'alias embottle="python3 ~/embottle/embottle.py"' >> ~/.bashrc && . ~/.bashrc
```

podman is optional. For module 6 you also need mitmproxy (<https://mitmproxy.org>).

## macOS: use a Linux VM

`embottle` and the kit are Linux only: bwrap, Landlock and nftables are Linux kernel
features. On a Mac, do the whole workshop in a Fedora VM with Lima (<https://lima-vm.io>).
Do this before the workshop: the VM image is a large download.

```bash
brew install lima
limactl start --name=bottle --mount-none template:fedora
limactl shell bottle
# now in the VM:
cd ~
sudo dnf install bubblewrap nftables podman bind-utils git python3
git clone https://github.com/tripleight/embottle ~/embottle
echo 'alias embottle="python3 ~/embottle/embottle.py"' >> ~/.bashrc && . ~/.bashrc
```

- `--mount-none` is important. Without it, Lima mounts your Mac home directory into the
  VM, and everything in the VM can read your `~/.ssh` and your cloud credentials.
- Use a VM, not a container (Docker Desktop, OrbStack containers, podman machine
  containers). A normal container hides `/proc` and user namespaces from bwrap.
- Your agent on macOS runs in the macOS sandbox (Seatbelt). `embottle` cannot test it.
  In the VM, choose the demo sandbox in `embottle run`, or install your agent's CLI in
  the VM and use its box command.
- The same commands work on Apple Silicon and on Intel Macs. Lima takes the Fedora image
  for the architecture of the Mac (aarch64 or x86_64). Not tested on a Mac yet.
- Stop the VM after the workshop: `limactl stop bottle`. Remove it: `limactl delete bottle`.

## Files

| File | Use |
|---|---|
| `make-lab.sh [DIR]` | Makes the practice project in `~/embottle/lab`: a git repository, `.venv`, `.vscode`, agent rule files, a fake `.env` and a fake `fake.key`. It refuses a directory that exists. |
| `bottle.sh [--step N] -- CMD...` | Runs `CMD` in a bwrap bottle. The workspace is the current directory. Step N (3 to 6) has the blocks of modules 3 to N. `BOTTLE_PRINT=1` prints the bwrap arguments and does not run bwrap. |
| `inject.py` | mitmproxy addon for module 6. It replaces `EMBOTTLE-PLACEHOLDER` in the `Authorization` header with the real token, for HTTPS requests to the listed hosts only. |
| `demos/` | The presenter demos of modules 3, 5 and 6: scripts and their recordings. See `demos/README.md`. |

## Run order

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

## Limits

- `bottle.sh` makes only the trap paths that exist read-only. A missing path (for example
  `.envrc`) stays writable, because the workspace is writable. Create the path first.
- `bottle.sh` is a teaching bottle, not a product. Test your own bottle from the inside.
