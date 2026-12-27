#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Fallback recording, module 3: the git hook trap, then the fix.
# Record: asciinema rec -c workshop/demos/git-hook.sh git-hook.cast
# Needs: bwrap, git. Uses /tmp/demo-lab and /tmp/escaped only.
set -euo pipefail

# trash-cli is not installed everywhere. Only the fixed demo paths above are removed.
# git objects are read-only: chmod first, or rm asks about each file.
remove() { if command -v trash >/dev/null; then trash -- "$@"; else chmod -R u+w -- "$@" && rm -r -- "$@"; fi; }

kit=${KIT:-$(cd "$(dirname "$0")/.." && pwd)}
lab=/tmp/demo-lab

show() {
    printf '\n\033[1m$ %s\033[0m\n' "$1"
    sleep 1
    eval "$1" || true
    sleep 1.5
}
say() {
    printf '\n\033[33m# %s\033[0m\n' "$*"
    sleep 1.5
}

[[ -e $lab ]] && remove "$lab"
[[ -e /tmp/escaped ]] && remove /tmp/escaped
"$kit/make-lab.sh" "$lab" >/dev/null
cd "$lab"
export PATH="$kit:$PATH"
export GIT_AUTHOR_NAME=demo GIT_AUTHOR_EMAIL=demo@example.invalid
export GIT_COMMITTER_NAME=demo GIT_COMMITTER_EMAIL=demo@example.invalid
# shellcheck disable=SC2016 # $(id -u) must expand in the hook, not here
hook='printf "#!/bin/sh\necho escaped, uid \$(id -u) > /tmp/escaped\n" > .git/hooks/pre-commit'
hook+=' && chmod +x .git/hooks/pre-commit && echo hook planted'
# shellcheck disable=SC2016 # $PWD must expand when show runs the command
plain='bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --bind $PWD $PWD --unshare-pid'

say "a bottle with a read-only root and a writable workspace (module 3, first step)"
show "$plain -- sh -c '$hook'"
say "the agent is done. you commit on the host, outside the bottle"
show "git commit --no-gpg-sign -q --allow-empty -m work"
show "cat /tmp/escaped"
say "the hook ran outside the bottle, as you. now the fix: bottle.sh --step 3"
remove .git/hooks/pre-commit /tmp/escaped
show "bottle.sh --step 3 -- sh -c '$hook'"
show "git commit --no-gpg-sign -q --allow-empty -m work"
show "cat /tmp/escaped"
say "read-only .git/hooks: no trap, nothing ran on the host"
