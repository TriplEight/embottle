#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The workshop bottle: one bwrap command that grows with each module.
# Usage: bottle.sh [--step N] -- CMD...
#   N = 3, 4, 5 or 6 (default 6). Step N has the blocks of modules 3 to N.
#   The workspace is the current directory.
#   BOTTLE_PRINT=1: print the bwrap arguments, one per line, and do not run bwrap.
set -euo pipefail

die() {
    echo "bottle: $*" >&2
    exit 2
}

step=6
if [[ ${1:-} == --step ]]; then
    (($# >= 2)) || die "--step needs a value: 3, 4, 5 or 6."
    step=$2
    shift 2
fi
[[ $step =~ ^[3-6]$ ]] || die "--step must be 3, 4, 5 or 6, not '$step'."
[[ ${1:-} == -- ]] && shift
(($#)) || die "no command. Example: bottle.sh --step 3 -- bash"

ws=$PWD
args=()
# bwrap fails on a bind whose source is missing, so add only the paths that exist.
ro_bind_existing() {
    local p
    for p; do
        if [[ -e $p ]]; then args+=(--ro-bind "$p" "$p"); fi
    done
}
hide_existing() {
    local p
    for p; do
        if [[ -d $p ]]; then args+=(--tmpfs "$p"); fi
    done
}

# Module 3, filesystem.
# Attack: the agent writes a git hook, a venv script or an editor task in the workspace,
# and a tool on the host runs it later, outside the bottle. Or it changes its own rules.
# Fix: all paths read-only, the workspace writable, then the trap paths read-only again
# (a later bind wins). Secret directories in home become empty.
args+=(--ro-bind / / --dev /dev --proc /proc --tmpfs /tmp)
args+=(--bind "$ws" "$ws")
ro_bind_existing "$ws/.git/hooks" "$ws/.git/config" "$ws/.venv/bin" "$ws/.vscode" \
    "$ws/.envrc" "$ws/.claude" "$ws/CLAUDE.md" "$ws/AGENTS.md" "$ws/.mcp.json" \
    "$ws/opencode.json"
hide_existing "$HOME/.ssh" "$HOME/.aws" "$HOME/.gnupg"
args+=(--unshare-pid --die-with-parent)

if ((step >= 4)); then
    # Module 4, sockets.
    # Attack: connect() to a Unix socket works on a read-only mount: docker, podman,
    # ssh-agent, D-Bus, the VPN daemon.
    # Fix: empty /run and runtime directory, no ssh-agent variable.
    args+=(--tmpfs /run)
    if [[ -n ${XDG_RUNTIME_DIR:-} && -d $XDG_RUNTIME_DIR ]]; then
        args+=(--tmpfs "$XDG_RUNTIME_DIR")
    fi
    args+=(--unsetenv SSH_AUTH_SOCK)
    # /etc/resolv.conf is often a link into /run (systemd-resolved, NetworkManager). The
    # empty /run breaks it, and DNS falls back to 127.0.0.1. Bind back the file only,
    # read-only: its directory also holds the resolver's control socket.
    resolv=$(realpath -e /etc/resolv.conf 2>/dev/null || true)
    if [[ $resolv == /run/* ]]; then args+=(--ro-bind "$resolv" "$resolv"); fi
fi

if ((step >= 5)); then
    # Module 5, egress.
    # Attack: HTTP and DNS to any host; abstract Unix sockets.
    # Fix: an empty network namespace. A proxy outside the bottle is the only way out.
    args+=(--unshare-net)
fi

if ((step >= 6)); then
    # Module 6, secrets.
    # Attack: tokens in the environment go into every child process and every log.
    # Fix: an empty environment, then only the variables that the agent needs.
    args+=(--clearenv --setenv PATH "$PATH" --setenv HOME "$HOME")
    args+=(--setenv TERM "${TERM:-dumb}" --setenv LANG "${LANG:-C.UTF-8}")
    # Attack: the agent reads a secret file in the workspace, for example .env.
    # Fix: an empty device in place of each .env file in the workspace root.
    shopt -s nullglob dotglob
    for f in "$ws"/*.env "$ws"/.env.*; do
        if [[ -f $f ]]; then args+=(--ro-bind /dev/null "$f"); fi
    done
    shopt -u nullglob dotglob
fi

if [[ ${BOTTLE_PRINT:-} == 1 ]]; then
    printf '%s\n' bwrap "${args[@]}" -- "$@"
    exit 0
fi
exec bwrap "${args[@]}" -- "$@"
