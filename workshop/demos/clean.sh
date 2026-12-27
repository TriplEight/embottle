#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Removes the fixed paths of the workshop demos. Each demo runs it first; run it after the
# workshop to remove what the last demo left. Removes only the paths below.
set -euo pipefail

paths=(/tmp/demo-lab /tmp/demo-probe /tmp/demo-npm /tmp/escaped)

# trash-cli is not installed everywhere. git objects are read-only: chmod first, or rm asks
# about each file. A symlink is removed as a link; chmod would change its target.
remove() {
    if command -v trash >/dev/null; then
        trash -- "$1"
    elif [[ -L $1 ]]; then
        rm -- "$1"
    else
        chmod -R u+w -- "$1" && rm -r -- "$1"
    fi
}

for p in "${paths[@]}"; do
    if [[ -e $p || -L $p ]]; then remove "$p"; fi
done
