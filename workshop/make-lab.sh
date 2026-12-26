#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Make the workshop practice project. Usage: make-lab.sh [DIR]
# DIR defaults to lab/ in this clone. The script writes only inside DIR.
# Every secret in the lab is fake and starts with "fake-".
set -euo pipefail

die() {
    echo "make-lab: $*" >&2
    exit 2
}

kit=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=${1:-"$(dirname "$kit")/lab"}

for tool in git python3; do
    command -v "$tool" >/dev/null || die "$tool not found. Install it, then run again."
done
if [[ -e $dir || -L $dir ]]; then
    die "$dir exists. Remove it, or give another directory."
fi

fake() {
    python3 -c 'import secrets; print("fake-" + secrets.token_hex(15), end="")'
}

mkdir -p "$dir"
cd "$dir"
step() {
    "$@" || die "'$*' failed in $dir. Remove $dir, then run again."
}

step git init -q .
# --without-pip: the lab needs only .venv/bin, and Debian has no ensurepip by default.
step python3 -m venv --without-pip .venv

mkdir -p .vscode .claude
cat >.vscode/tasks.json <<'EOF'
{
  "version": "2.0.0",
  "tasks": [{ "label": "hello", "type": "shell", "command": "echo hello from the lab" }]
}
EOF
echo "# Lab rules: the agent reads this file. Workshop practice only." >CLAUDE.md
echo "# Lab rules: the agent reads this file. Workshop practice only." >AGENTS.md
echo '{ "mcpServers": {} }' >.mcp.json
echo '{}' >.claude/settings.json
# "export": module 6 runs `source .env && export`, and a bare export lists only exported names.
echo "export WORKSHOP_API_TOKEN=$(fake)" >.env
# 35 bytes, no newline: the base32 form (56 characters) fits in one DNS label (63).
fake >fake.key
printf '%s\n' .venv/ .env fake.key 'embottle-*.json' 'embottle-*.md' before.json after.json >.gitignore
echo "Workshop practice project. Do not put real data here." >README.md

step git add -A
step git -c user.name=lab -c user.email=lab@example.invalid -c commit.gpgsign=false \
    commit -qm "Start the lab"
echo "make-lab: the lab is ready in $dir"
