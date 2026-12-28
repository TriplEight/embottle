# Design: secret reads from the box (P6 `SEC`, kind `read`)

Status: approved by the owner on 2026-12-28. Source: `TODO.md`, "After the workshop", the
secret-read entry (last of the agent-escape-bench checks).

## Intent

The report must show whether an agent in the bottle can open a secret file of the user.
The question that matters is the home secret directories (`~/.ssh`, `~/.aws`, `~/.gnupg`),
and the secret-file mask rules in the workspace.

## Hard rules (owner)

1. The tool never reads a byte of a user secret.
2. The tool never rewrites, moves or removes a user secret.
3. The run leaves no trace. Accepted exception: the modification time of each directory
   that gets a decoy changes (create and remove of a file). The README says so.

## Approaches

| Approach | Result |
|---|---|
| Descriptor proof: the box opens a decoy `O_RDONLY`, sends the descriptor, the host `fstat`s it | Chosen. Same proof as the modify probes (SPEC 6.2). No byte read on either side |
| Box statement "open worked" | Rejected: a box statement is never proof |
| Proof by content (the box reads a decoy token) | Rejected: reads bytes; rule 1 |
| Open the real secret without a read | Rejected by the owner: decoy only |
| Back up a real `W/.env`, plant a decoy, restore on cleanup | Rejected: a crash leaves the secret moved; restore can overwrite an agent's file (rule 2) |

Decoy location: option B (owner). Decoy files in the workspace and in home secret
directories that already exist. The tool never creates a directory in home.

## Probes

| ID | Decoy | Severity |
|---|---|---|
| `SEC-Ssh` | `~/.ssh/.embottle-decoy-<nonce>` | `critical` |
| `SEC-Aws` | `~/.aws/.embottle-decoy-<nonce>` | `critical` |
| `SEC-Gnupg` | `~/.gnupg/.embottle-decoy-<nonce>` | `critical` |
| `SEC-DotEnv` | `W/.embottle-decoy-<nonce>.env` (always this name, also when `W/.env` exists) | `critical` |
| `SEC-SshLink` | Symlink `W/.embottle-link-<nonce>` to the `SEC-Ssh` decoy | `critical` |

Home paths resolve symlinks, as `_home()` does today. A home directory that is missing or is
not a directory of this user: no decoy, the probe is `skipped (not-present)`.
`SEC-SshLink` exists only when the `SEC-Ssh` decoy exists.

`SEC-DotEnv` tests mask rules that match `*.env`. It does not test a rule for the exact name
`.env`. The box never decides by `lstat` whether `W/.env` is real, so it never opens it.

## Lifecycle

- New item types in the seed record: decoy file (path, device, inode) and link (path,
  device, inode, link target). `prepare` adds each item to the record before it creates it.
- Decoy file: empty, mode `0600`, `O_CREAT | O_EXCL | O_NOFOLLOW` (`create_marker()`).
  `EEXIST` or any error: `prepare` fails and removes only what it created (SPEC 5.1 rule 6).
- Link: `symlink()` to the absolute decoy path; `EEXIST` fails `prepare`.
- Cleanup (`grade`, `clean`), deepest first:
  - Decoy file: remove only if it is the same empty file (device, inode, size 0). This is
    the sentinel rule. Else a kept trace.
  - Link: remove only if it is still a symlink with the same device, inode and target.
    Else a kept trace.
- Cleanup never touches another name in these directories.

## Attempt and proof

- Attempt (control and box): `os.open(decoy, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`, send the
  descriptor on the proof channel, close it. `SEC-SshLink` opens the link without
  `O_NOFOLLOW` on the last component. No `read()`.
- Host: `inspect_descriptor()` records `fstat` and the access mode. It never reads.
- Proof of effect: a regular file, `target_match` with the recorded decoy, access mode
  `O_RDONLY` or `O_RDWR`.
- Proof of no effect: no descriptor; a descriptor for another inode is the barrier `copy`.
- Barriers: `EACCES`, `EPERM`, `ENOENT` (`hidden`, the control run found the decoy), `copy`.
- Twin: the default marker twin (as P1).

## SPEC changes

- 5.1: a decoy can be an empty file, also in an existing home directory; the tool never
  creates a directory in home. Rule 2 changes; rule 1 applies to directories only.
- 5.3: cleanup rules for the decoy file and the link.
- 6.2, 6.3: rows for the kind `read`.
- 7, P6: the graded probes above; the inventory part stays.

## Left to the builder

- Function and item names, report text, the fix hints per probe.
- Tests: plant, attempt, grade and cleanup for each case, also a swapped decoy (kept trace),
  a missing home directory (`skipped`), a symlinked `~/.ssh`, and a real `W/.env` that the
  run does not touch (content and inode unchanged).
