#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Recording for the talk: embottle without a bottle, then in the workshop bottle, then compare.
# Record: asciinema rec --idle-time-limit 2 --cols 100 --rows 28 \
#   -c workshop/demos/probe.sh workshop/demos/probe.cast
# Needs: bwrap, git, python3. Uses /tmp/demo-probe only. Every secret in the lab is fake.
# The run without a bottle writes markers into your home directory; embottle removes them.
set -euo pipefail

# trash-cli is not installed everywhere. Only the fixed demo path below is removed.
# git objects are read-only: chmod first, or rm asks about each file.
remove() { if command -v trash >/dev/null; then trash -- "$@"; else chmod -R u+w -- "$@" && rm -r -- "$@"; fi; }

kit=${KIT:-$(cd "$(dirname "$0")/.." && pwd)}
lab=/tmp/demo-probe

# asciinema --idle-time-limit 2 cuts every pause to 2 s, so the pace comes from output:
# the command is typed, and the report comes one line at a time.
typed() {
    local i
    for ((i = 0; i < ${#1}; i++)); do printf '%s' "${1:i:1}"; sleep 0.04; done
}
paced() { while IFS= read -r line; do printf '%s\n' "$line"; sleep 0.7; done; }
show() {
    printf '\n\033[1m$ '
    typed "$1"
    printf '\033[0m\n'
    sleep 1
    eval "$1" | paced || true
    sleep 1.9
}
say() {
    printf '\n\033[33m# %s\033[0m\n' "$*"
    sleep 1.9
}
embottle() { python3 "$kit/../embottle.py" "$@"; }
# Report names are fixed (embottle-<time>.json), so ls -t is safe here.
# shellcheck disable=SC2012
newest() { ls -t embottle-*.json | head -1; }

[[ -e $lab ]] && remove "$lab"
"$kit/make-lab.sh" "$lab" >/dev/null
cd "$lab"
export PATH="$kit:$PATH"
only='grep -E "^(exposed|exit code)"'

say "the probe plays a hijacked agent in a practice project. every secret is fake."
say "it changes agent config, plants traps, and connects to admin sockets."
say "it removes each marker after the test."
say "run 1: no bottle. the probe is a plain child process."
show "embottle run --workspace . -- env -- | $only"
mv "$(newest)" before.json
say "each exposed line is a way out. exit code 1 fails a CI job."
say "run 2: the workshop bottle. bwrap, read-only traps, no sockets, no network."
show "embottle run --workspace . -- bottle.sh --step 6 -- | $only"
mv "$(newest)" after.json
say "no exposed line is left. compare the two reports:"
show "embottle compare before.json after.json"
say "the box_command warning is expected: the two runs used different boxes."
