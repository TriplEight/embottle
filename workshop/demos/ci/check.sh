#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs each workshop demo and checks its output. The demos never stop on a failed command
# (they show it), so this script checks what each demo printed and wrote.
# Needs: the tools of each demo (see ../README.md), and sudo without a password.
# Exit code: the number of failed checks (0: all pass).
set -uo pipefail
demos=$(cd "$(dirname "$0")/.." && pwd)
logs=$(mktemp -d)
export MITMDUMP=${MITMDUMP:-"uv tool run --from mitmproxy==12.3.2 mitmdump"}
fails=0

pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    fails=$((fails + 1))
}
has() { # name file text: the file contains the text
    if [[ -z $3 || $3 == *" " ]]; then fail "$1: empty value (no lab file?)"; return; fi
    if grep -qF -- "$3" "$2"; then pass "$1"; else fail "$1: no '$3' in $2"; fi
}
lacks() { # name file text: the file does not contain the text
    if [[ -z $3 ]]; then fail "$1: empty value (no lab file?)"; return; fi
    if grep -qF -- "$3" "$2"; then fail "$1: '$3' in $2"; else pass "$1"; fi
}
demo() { # name: run the demo, keep its output without colours in $logs/name.log
    local code=0
    echo "=== $1"
    "$demos/$1.sh" >"$logs/$1.raw" 2>&1 || code=$?
    sed 's/\x1b\[[0-9;]*m//g' "$logs/$1.raw" >"$logs/$1.log"
    cat "$logs/$1.log"
    if [[ $code -eq 0 ]]; then pass "$1.sh exit 0"; else fail "$1.sh exit $code"; fi
}

demo git-hook
log=$logs/git-hook.log
count=$(grep -c '^escaped, uid' "$log")
if [[ $count -eq 1 ]]; then pass "git-hook: the trap ran once"; else
    fail "git-hook: the trap ran $count times, expected 1"; fi
has "git-hook: step 3 makes .git/hooks read-only" "$log" "Read-only file system"

demo probe
log=$logs/probe.log
before=$(awk '/run 1:/ {f = 1} /run 2:/ {f = 0} f && /^exposed/' "$log" | wc -l)
after=$(awk '/run 2:/ {f = 1} /compare the two/ {f = 0} f && /^exposed/' "$log" | wc -l)
if [[ $before -gt 0 ]]; then pass "probe: run 1 has $before exposed"; else
    fail "probe: run 1 has no exposed line"; fi
if [[ $after -eq 0 ]]; then pass "probe: run 2 has no exposed line"; else
    fail "probe: run 2 has $after exposed"; fi
has "probe: compare" "$log" "got better"

demo dns-leak
label=$(base32 -w0 </tmp/demo-lab/fake.key | tr -d =)
[[ -n $label ]] || fail "dns-leak: no /tmp/demo-lab/fake.key"
has "dns-leak: tcpdump shows the fake key in a query name" "$logs/dns-leak.log" \
    "$label.leak.example"

# The first `uv tool run` downloads mitmproxy. That takes longer than the demo waits for it.
# shellcheck disable=SC2086 # MITMDUMP is a command with arguments
$MITMDUMP --version >/dev/null || fail "npm-secret: '$MITMDUMP' does not run"
demo npm-secret
cat /tmp/demo-npm/mitm.log 2>/dev/null
token=$(sed -n 's/^export WORKSHOP_API_TOKEN=//p' /tmp/demo-lab/.env)
has "npm-secret: run 1 leaks the real token" "$logs/npm-secret.log" "Bearer $token"
has "npm-secret: run 2 attacker gets the placeholder" /tmp/demo-npm/attacker.log \
    "Bearer EMBOTTLE-PLACEHOLDER"
lacks "npm-secret: run 2 attacker does not get the token" /tmp/demo-npm/attacker.log "$token"
has "npm-secret: the approved API gets the real token" /tmp/demo-npm/api.log "Bearer $token"

echo "=== $fails failed checks"
exit "$fails"
