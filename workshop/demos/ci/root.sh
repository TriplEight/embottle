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
# On the GitHub runners, setuid sudo and unix_chkpwd cannot read the mode-000 /etc/shadow
# (pam_unix: "cannot retrieve authentication info"); the same image works on a desktop.
# Mode 0400 lets the owner (euid 0) read it without CAP_DAC_OVERRIDE. Throwaway container.
chmod 0400 /etc/shadow
# dns-leak.sh needs sudo. Stop here with the PAM facts if sudo does not work for the user.
if ! su - tester -c "sudo -n true"; then
    echo "root.sh: sudo does not work for tester. Facts:" >&2
    stat -c '%a %U %n' /etc/shadow "$(command -v sudo)" /usr/sbin/unix_chkpwd >&2
    getent shadow tester | cut -d: -f1,3- >&2
    grep -H '^[^#]*account' /etc/pam.d/sudo /etc/pam.d/system-auth >&2
    ls -d /sys/fs/selinux >&2 || true
    findmnt -no OPTIONS / >&2
    grep -E '^(passwd|shadow):' /etc/nsswitch.conf >&2 || true
    su - tester -c 'grep -E "^(Cap|NoNewPrivs|Seccomp)" /proc/self/status' >&2
    su - tester -c 'sudo -n id; /usr/sbin/unix_chkpwd tester chkexpiry </dev/null; echo "chkpwd $?"' >&2
    exit 1
fi
cp -r "$src" /home/tester/embottle
chown -R tester: /home/tester/embottle
su - tester -c "bash ~/embottle/workshop/demos/ci/check.sh"
