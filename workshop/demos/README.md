# Workshop demos

Each demo is a script that you can run, and a recording of the same script. The presenter
runs the script live and plays the recording if the live demo fails. You can run each
script yourself after the workshop. Linux only (on a Mac, run them in the VM, see
`../README.md`).

| Module | Run | Play the recording |
|---|---|---|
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
- To play a recording: `asciinema` (Linux and macOS). Space pauses, `Ctrl-C` quits.

## What the scripts touch

- `/tmp/demo-lab` (a new practice project from `make-lab.sh`), `/tmp/escaped` and
  `/tmp/demo-npm`. Each run removes them first.
- `npm-secret.sh` listens on 127.0.0.1 only: port 18080 (the attacker), 18443 (the approved
  API, host `localhost`) and 18081 (mitmproxy). `listeners.py` logs the `Authorization`
  header that each listener receives. Every token is fake.
- `dns-leak.sh` asks for a name under `.example`, a reserved name. No one can own it, so the
  fake secret goes only to your resolver and the root servers.
