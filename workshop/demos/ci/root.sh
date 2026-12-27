#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Root part of the demo CI, for Fedora: install the demo tools, make a user with sudo,
# copy the repository, run check.sh as that user. The exit code is the one of check.sh.
# Run: root.sh REPO_DIR   (in a privileged container, or in a VM with sudo)
set -euo pipefail
src=${1:?usage: root.sh REPO_DIR}

dnf install -y -q bubblewrap git python3 bind-utils tcpdump sudo procps-ng \
    nodejs-npm openssl uv util-linux shadow-utils
id tester >/dev/null 2>&1 || useradd --create-home tester
echo "tester ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/tester
cp -r "$src" /home/tester/embottle
chown -R tester: /home/tester/embottle
su - tester -c "bash ~/embottle/workshop/demos/ci/check.sh"
