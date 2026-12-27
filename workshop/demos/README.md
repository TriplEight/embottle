# Workshop demos

Each demo is a script that you can run, and a recording of the same script. The presenter
runs the script live and plays the recording if the live demo fails. You can run each
script yourself after the workshop. Linux only (on a Mac, run them in the VM, see
`../README.md`).

| Module | Run | Play the recording |
|---|---|---|
| Talk, probe before and after | `workshop/demos/probe.sh` | `asciinema play workshop/demos/probe.cast` |
| 3, git hook trap | `workshop/demos/git-hook.sh` | `asciinema play workshop/demos/git-hook.cast` |
| 5, DNS leak | `workshop/demos/dns-leak.sh` | `asciinema play workshop/demos/dns-leak.cast` |
| 6, npm install script | `workshop/demos/npm-secret.sh` | `asciinema play workshop/demos/npm-secret.cast` |

## Needs

- All: `bwrap`, `git`, `python3` (the packages of the workshop install line).
- `dns-leak.sh`: `dig`, `tcpdump`, and `sudo` for `tcpdump` only.
- `npm-secret.sh`: `npm`, `curl`, `openssl`, and mitmproxy 12.3.2:
  `uv tool install mitmproxy==12.3.2`, or set
  `MITMDUMP="uv tool run --from mitmproxy==12.3.2 mitmdump"`. mitmproxy needs Python 3.12
  or later; `uv` downloads one if necessary.
- `npm-secret.sh` passes `--allow-scripts=left-pad-pro`. New npm versions block the install
  scripts of dependencies by default; the flag allows this one package, as an agent does when
  it "fixes" a blocked install. Older npm versions run the script anyway and ignore the flag.
- To play a recording: `asciinema` (Linux and macOS). Space pauses, `Ctrl-C` quits.

## CI

`.github/workflows/demos.yml` runs each demo and checks its output with
`workshop/demos/ci/check.sh`, in a Fedora container on Linux x86_64 and arm64. CI has no
macOS job; the Lima path (`../../README.md`, macOS section) is tested by hand. Run the same check on your machine, in a privileged Fedora container:

```bash
podman run --rm --privileged -v "$PWD:/src:ro,Z" registry.fedoraproject.org/fedora:41 \
    bash /src/workshop/demos/ci/root.sh /src
```

## What the scripts touch

- `/tmp/demo-lab` and `/tmp/demo-probe` (new practice projects from `make-lab.sh`),
  `/tmp/escaped` and `/tmp/demo-npm`. Each run removes them first with `clean.sh`. Run
  `workshop/demos/clean.sh` after the last demo to remove them. It uses `trash` when
  trash-cli is installed, else `rm`.
- `probe.sh` runs the probe once without a bottle. That run writes markers into your agent
  config directories in your home directory. `embottle` removes each marker after the test.
- `npm-secret.sh` listens on 127.0.0.1 only: port 18080 (the attacker), 18443 (the approved
  API, host `localhost`) and 18081 (mitmproxy). `listeners.py` logs the `Authorization`
  header that each listener receives. Every token is fake.
- `dns-leak.sh` asks for a name under `.example`, a reserved name. No one can own it, so the
  fake secret goes only to your resolver and the root servers.
