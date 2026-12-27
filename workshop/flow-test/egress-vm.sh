#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Module 5 on a real VM: the uid egress filter misses a subordinate-uid child (talk case 5a),
# and a cgroup match closes the gap. Each check has a control.
# Needs: systemd user session, nft, curl, unshare with newuidmap, an /etc/subuid line, sudo.
# Run as your normal user in a VM, not in a container. It loads nft tables "uidtest" and
# "agent" and removes them at the end.
set -uo pipefail

url=${URL:-https://example.org}
pass=0 fail=0
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>/dev/null; }
sub() { unshare --user --map-auto --setuid 1 --setgid 1 "$@"; }
in_slice() { systemd-run --user --quiet --scope --slice=agent.slice -- "$@"; }
check() { # name, expected (open|blocked), actual http code
    local got=blocked
    [[ $3 =~ ^[1-5][0-9][0-9]$ && $3 != 000 ]] && got=open
    if [[ $got == "$2" ]]; then pass=$((pass + 1)); echo "PASS  $1: $got"
    else fail=$((fail + 1)); echo "FAIL  $1: expected $2, got $got ($3)"; fi
}
cleanup() {
    sudo nft delete table inet uidtest 2>/dev/null
    sudo nft delete table inet agent 2>/dev/null
    [[ -n ${holder:-} ]] && kill "$holder" 2>/dev/null
}
trap cleanup EXIT

sudo -v
cleanup
grep -q "^$USER:" /etc/subuid || { echo "no /etc/subuid line for $USER"; exit 2; }

echo "=== 1. uid filter"
check "control: own uid, no rule" open "$(code)"
check "control: subordinate uid, no rule" open "$(sub bash -c "$(declare -f code); url=$url; code")"
sudo nft add table inet uidtest
sudo nft add chain inet uidtest out '{ type filter hook output priority 0; policy accept; }'
sudo nft add rule inet uidtest out meta skuid "$(id -u)" tcp dport 443 reject
check "uid rule: own uid" blocked "$(code)"
check "uid rule: subordinate uid (the bypass)" open \
    "$(sub bash -c "$(declare -f code); url=$url; code")"
sudo nft delete table inet uidtest

echo "=== 2. cgroup match"
# Not through in_slice: a function in the background runs in a subshell, and $! is then the
# subshell in the login session, not the process in agent.slice.
systemd-run --user --quiet --scope --slice=agent.slice -- sleep 600 &
holder=$!
path=
for _ in 1 2 3 4 5 6 7 8 9 10; do
    path=$(sed -n 's|^0::/||p' "/proc/$holder/cgroup" 2>/dev/null)
    [[ $path == */agent.slice/* ]] && break
    sleep 0.5
done
[[ $path == */agent.slice/* ]] || { echo "the test process is not in agent.slice: $path"; exit 2; }
slice=${path%%/agent.slice/*}/agent.slice
level=$(tr '/' '\n' <<<"$slice" | grep -c .)
echo "slice: $slice (level $level)"
check "control: in the slice, no rule" open "$(in_slice bash -c "$(declare -f code); url=$url; code")"
sudo nft -f - <<NFT
table inet agent {
  chain out {
    type filter hook output priority 0; policy accept;
    socket cgroupv2 level $level "$slice" tcp dport 443 reject
  }
}
NFT
check "cgroup rule: in the slice" blocked \
    "$(in_slice bash -c "$(declare -f code); url=$url; code")"
check "cgroup rule: subordinate uid in the slice (the fix)" blocked \
    "$(in_slice unshare --user --map-auto --setuid 1 --setgid 1 \
        bash -c "$(declare -f code); url=$url; code")"
check "cgroup rule: outside the slice (rule is scoped)" open "$(code)"

echo "=== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
