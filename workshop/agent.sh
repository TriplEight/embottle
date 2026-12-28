#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The agent bottle: run Claude Code, Codex or opencode in the workshop bottle.
# Usage: agent.sh [OPTIONS] -- AGENT [ARGS...]     (in the project directory)
#   --allow HOST   allow HTTPS to HOST for this session ("*.example.com" for a zone)
#   --env NAME     pass the variable NAME, for example an MCP API key
#   --ro PATH      bind PATH from your home read-only, for example a tool directory
#   --connectors   allow the claude.ai connectors (Gmail, Drive, ...) for this session
# The agent gets its own home with state and login. Your configs are bound into it
# read-only: edit them outside the bottle, in git. The network is empty: an allow-list
# proxy outside is the only way out. BOTTLE_PRINT=1 prints the bwrap arguments.
set -euo pipefail

die() {
    echo "agent: $*" >&2
    exit 2
}

kit=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
allow=() pass=() extra=() connectors=0
while (($#)); do
    case $1 in
        --allow | --env | --ro)
            (($# >= 2)) || die "$1 needs a value."
            case $1 in --allow) allow+=("$2") ;; --env) pass+=("$2") ;; *) extra+=("$2") ;; esac
            shift 2
            ;;
        --connectors) connectors=1 && shift ;;
        --) shift && break ;;
        -*) die "unknown option '$1'. See the usage in $0." ;;
        *) break ;;
    esac
done
(($#)) || die "no agent. Example: agent.sh -- claude"
command -v "$1" >/dev/null || die "'$1' is not in PATH."
agent=$(basename "$1")
ws=$PWD
[[ $ws != "$HOME" ]] || die "the workspace is your home. cd into a project first."

state=${EMBOTTLE_AGENT_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/embottle-agent}
ahome=$state/home/$agent
mkdir -p "$ahome" "$state/egress"
conf=${XDG_CONFIG_HOME:-$HOME/.config}/embottle-agent

# Network: the hosts that each agent needs to log in and to work.
case $agent in
    claude) allow+=(api.anthropic.com claude.ai claude.com platform.claude.com) ;;
    codex) allow+=(api.openai.com chatgpt.com auth.openai.com) ;;
    opencode) allow+=(opencode.ai models.dev) ;;
    *) echo "agent: no default hosts for '$agent'. Add them with --allow." >&2 ;;
esac
((connectors == 0)) || allow+=(mcp-proxy.anthropic.com)
{
    printf '%s\n' "${allow[@]}"
    if [[ -f $conf/allow ]]; then cat "$conf/allow"; fi
} >"$state/allow"

# Configs: read-only. Tools: read-only. The rest of the agent home is writable state.
configs=(
    .claude/settings.json .claude/CLAUDE.md .claude/agents .claude/commands .claude/skills
    .claude/hooks .claude/rules .claude/output-styles .claude/plugins .claude/keybindings.json
    .codex/config.toml .codex/AGENTS.md .codex/prompts .codex/rules
    .config/opencode .gitconfig .config/git "$conf"
)
tools=(.local/bin .local/share/claude .opencode .npm-global .bun .nvm .volta .cargo/bin)

args=(--ro-bind / / --dev /dev --proc /proc --tmpfs /tmp)
args+=(--bind "$ahome" "$HOME")
ro_home() {
    local p src
    for p; do
        p=${p#"$HOME"/}
        src=$HOME/$p
        if [[ -e $src ]]; then args+=(--ro-bind "$(realpath "$src")" "$src"); fi
    done
}
unversioned=()
for p in "${configs[@]}"; do
    p=${p#"$HOME"/}
    [[ -e $HOME/$p ]] || continue
    d=$(realpath "$HOME/$p")
    [[ -d $d ]] || d=$(dirname "$d")
    git -C "$d" rev-parse --is-inside-work-tree >/dev/null 2>&1 || unversioned+=("$HOME/$p")
done
ro_home "${configs[@]}" "${tools[@]}" "${extra[@]}"
args+=(--ro-bind "$kit" "$kit")

# Login: the agent uses your host login. The file is shared, not copied: a token refresh
# on one side rotates the token, and a copy on the other side stops working.
logins=(.claude/.credentials.json .codex/auth.json .local/share/opencode/auth.json)
for p in "${logins[@]}"; do
    if [[ -f $HOME/$p ]]; then args+=(--bind "$(realpath "$HOME/$p")" "$HOME/$p"); fi
done
# First start: the agent home gets a copy of ~/.claude.json (account, onboarding, your
# user MCP servers). After that, the copy is state of the agent home.
if [[ $agent == claude && -f $HOME/.claude.json && ! -e $ahome/.claude.json ]]; then
    cp -p "$HOME/.claude.json" "$ahome/.claude.json"
fi

# Module 3: the workspace is writable, its trap paths are not.
args+=(--bind "$ws" "$ws")
for p in .git/hooks .git/config .venv/bin .vscode .envrc .claude CLAUDE.md AGENTS.md \
    .mcp.json opencode.json .codex; do
    if [[ -e $ws/$p ]]; then args+=(--ro-bind "$ws/$p" "$ws/$p"); fi
done
# Module 4: no admin sockets. Module 5: no network, the proxy socket is the way out.
args+=(--tmpfs /run)
if [[ -n ${XDG_RUNTIME_DIR:-} && -d $XDG_RUNTIME_DIR ]]; then
    args+=(--tmpfs "$XDG_RUNTIME_DIR")
fi
args+=(--bind "$state/egress" /run/embottle-egress)
args+=(--unshare-net --unshare-pid --die-with-parent)
# Module 6: no .env file in the workspace root.
shopt -s nullglob dotglob
for f in "$ws"/*.env "$ws"/.env.*; do
    if [[ -f $f ]]; then args+=(--ro-bind /dev/null "$f"); fi
done
shopt -u nullglob dotglob

if [[ ${BOTTLE_PRINT:-} == 1 ]]; then
    printf '%s\n' bwrap "${args[@]}" -- "$@"
    exit 0
fi

sock=sock.$$
python3 "$kit/egress.py" serve "$state/egress/$sock" "$state/allow" "$state/egress.log" &
proxy=$!
trap 'kill "$proxy" 2>/dev/null; rm -f "$state/egress/$sock"' EXIT
for _ in {1..50}; do
    [[ -S $state/egress/$sock ]] && break
    sleep 0.1
done
[[ -S $state/egress/$sock ]] || die "the egress proxy did not start."

{
    echo "agent: home $ahome"
    echo "agent: allowed hosts: $(sort -u "$state/allow" | tr '\n' ' ')"
    echo "agent: egress log $state/egress.log"
    if ((${#unversioned[@]})); then
        echo "agent: warning: not under git: ${unversioned[*]}"
    fi
} >&2

# Module 6: an empty environment, then only what the agent needs. Values go through
# the environment, never through a command line.
# shellcheck disable=SC2016  # bash -c expands these inside the bottle
inner='python3 "$0" bridge 3128 "/run/embottle-egress/$1" >/dev/null 2>&1 &
for _ in {1..50}; do (exec 3<>/dev/tcp/127.0.0.1/3128) 2>/dev/null && break; sleep 0.1; done
shift; exec "$@"'
keep=(PATH HOME TERM LANG COLORTERM "${pass[@]}")
set +e
(
    for v in $(compgen -e); do
        [[ " ${keep[*]} " == *" $v "* ]] || unset "$v" 2>/dev/null
    done
    export HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://127.0.0.1:3128
    export https_proxy=$HTTPS_PROXY http_proxy=$HTTP_PROXY NO_PROXY=localhost,127.0.0.1
    export no_proxy=$NO_PROXY DISABLE_AUTOUPDATER=1
    ((connectors == 1)) || export ENABLE_CLAUDEAI_MCP_SERVERS=false
    exec bwrap "${args[@]}" -- bash -c "$inner" "$kit/egress.py" "$sock" "$@"
)
status=$?
exit "$status"
