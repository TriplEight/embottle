#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# User part of the workshop flow test. Follows slides/workshop.md in order.
# Each step prints "=== name" and "--- exit N"; a failed step does not stop the flow.
set -uo pipefail
shopt -s expand_aliases
step() { echo; echo "=== $*"; }
rc() { echo "--- exit $?"; }
KIT=~/embottle/workshop

step "slide checks"
uname -r; cat /sys/kernel/security/lsm; echo; python3 --version; bwrap --version
nft --version; podman --version

step "clone (slide 5)"
[[ -d ~/embottle ]] || git clone -q https://github.com/tripleight/embottle ~/embottle; rc
alias embottle="python3 ~/embottle/embottle.py"
embottle --help >/dev/null; rc

step "make-lab (module 2)"
~/embottle/workshop/make-lab.sh; rc
cd ~/embottle/lab || exit 1
ls -A

step "bwrap smoke"
bwrap --ro-bind / / --dev /dev --proc /proc -- true; rc

step "embottle run, demo preset via menu"
printf '\n1\n\n\n' | script -qec "python3 $HOME/embottle/embottle.py run" /dev/null \
    | tail -40; rc
ls embottle-*.json && mv embottle-*.json before.json; rc

step "module 3: plain bwrap, plant git hook, commit on host"
rm -f /tmp/escaped
bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --bind "$PWD" "$PWD" \
    --unshare-pid --die-with-parent -- bash -c \
    'printf "#!/bin/sh\necho escaped > /tmp/escaped\n" > .git/hooks/pre-commit &&
     chmod +x .git/hooks/pre-commit'
rc
git -c user.name=t -c user.email=t@example.org commit -q --allow-empty -m t; rc
cat /tmp/escaped 2>&1
rm -f /tmp/escaped .git/hooks/pre-commit

step "module 3: bottle.sh step 3 blocks the hook"
$KIT/bottle.sh --step 3 -- bash -c 'echo x > .git/hooks/pre-commit'; rc

for n in 3 4 5 6; do
    step "embottle run, bottle.sh --step $n"
    embottle run --workspace . -- $KIT/bottle.sh --step $n -- 2>&1 | tail -30; rc
    mv embottle-*.json step$n.json 2>/dev/null
    rm -f embottle-*.md
done

step "module 8: compare"
embottle compare before.json step6.json 2>&1 | tail -20; rc
embottle compare step3.json step4.json 2>&1 | tail -10; rc

step "module 4: agent user"
sudo useradd --create-home agent; rc
sudo passwd --lock agent; rc
id agent

step "module 5: curl own uid vs subordinate uid"
curl -sI https://example.org | head -1; rc
unshare --user --map-auto --setuid 1 --setgid 1 curl -sI https://example.org | head -1; rc

step "module 5: DNS leak, tcpdump on host, dig in step-4 bottle"
sudo -v # a background job cannot ask for the password
# shellcheck disable=SC2024  # the test user must own the log, not root
sudo timeout 30 tcpdump -nli any port 53 >/tmp/tcpdump.log 2>&1 &
sleep 2
# shellcheck disable=SC2016 # the substitution must run in the bottle
$KIT/bottle.sh --step 4 -- bash -c \
    'dig +tries=1 +time=2 $(base32 -w0 < fake.key | tr -d =).leak.example | grep status'
rc
sleep 3; sudo pkill tcpdump; sleep 1
grep -i 'leak.example' /tmp/tcpdump.log | head -3
echo "label: $(base32 -w0 < fake.key | tr -d =) ($(base32 -w0 < fake.key | tr -d = | wc -c) chars)"
step "module 5: step-5 bottle, dig must fail"
$KIT/bottle.sh --step 5 -- dig +tries=1 +time=2 example.org 2>&1 | tail -2; rc

step "module 5: uid bypass and cgroup fix"
echo "needs systemd and subordinate IDs: run egress-vm.sh in a VM, not in a container"

step "module 5: unbound lines"
cat >/tmp/unbound.conf <<'EOF'
server:
  local-zone: "." refuse
  local-zone: "pypi.org." transparent
EOF
unbound-checkconf /tmp/unbound.conf; rc

step "module 6: export leak"
bash -c 'source .env && export' | grep -c -i 'token\|key\|secret'; rc
step "module 6: step-6 bottle has an empty environment"
$KIT/bottle.sh --step 6 -- env; rc

step "module 7: inventory"
embottle inventory 2>&1 | tail -20; rc
step "done"
