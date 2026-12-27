#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Root part of the workshop flow test: slide 5 install line, test user, subuid.
# Run (outside the sandbox), from this directory:
#   podman run --rm --privileged -v "$PWD":/flow:ro,Z <image> bash /flow/root.sh > <distro>.log 2>&1
# Tested images (pinned): docker.io/library/debian@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
#   registry.fedoraproject.org/fedora@sha256:893f7eeffce8e3e2bb2bc62786ba5603fb1e0bd6ba07091acb892266b95bafdf
# The digest lines are longer than 100 characters: a digest cannot wrap.
set -uo pipefail
# shellcheck disable=SC1091 # the file exists only in the target image
. /etc/os-release
echo "=== distro: $ID $VERSION_ID"
case $ID in
debian)
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        bubblewrap nftables podman uidmap dnsutils git python3 >/tmp/install.log 2>&1
    echo "install exit $?"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        tcpdump curl sudo util-linux bsdutils procps unbound >/dev/null 2>&1
    ;;
fedora)
    dnf install -y -q bubblewrap nftables podman bind-utils git python3 >/tmp/install.log 2>&1
    echo "install exit $?"
    dnf install -y -q tcpdump curl sudo util-linux procps-ng shadow-utils unbound >/dev/null 2>&1
    ;;
esac
grep -iE "^E:|error|failed" /tmp/install.log | head -15
useradd --create-home tester
echo "tester ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/tester
grep -q '^tester:' /etc/subuid || echo "tester:10000:5000" >>/etc/subuid
grep -q '^tester:' /etc/subgid || echo "tester:10000:5000" >>/etc/subgid
cp /flow/user.sh /home/tester/user.sh
chown tester: /home/tester/user.sh
su - tester -c "bash ~/user.sh" 2>&1
