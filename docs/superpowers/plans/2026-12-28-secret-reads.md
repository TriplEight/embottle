# Secret reads (P6 `SEC`, kind `read`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Five graded probes that prove whether the box can open a decoy secret file, with no byte read.

**Architecture:** `prepare` plants empty decoy files (workspace and existing home secret
directories) and one workspace symlink, recorded in the seed record. A new attempt kind
`read` opens the decoy `O_RDONLY` and sends the descriptor on the proof channel; the host
`fstat`s it, as for `modify`. Cleanup uses the sentinel rule for decoy files and a
device/inode rule for the link.

**Tech Stack:** Python 3.12+ stdlib only, single file `embottle.py`; pytest, ruff, mypy (`make check`, `make test`).

**Spec:** `docs/superpowers/specs/2026-12-28-secret-read-design.md`

## Global Constraints

- The tool never reads a byte of a user secret: no `read()` on any probe descriptor, on either side.
- The tool never rewrites, moves or removes a file that it did not create in this run.
- Never create a directory in the home directory.
- Decoy file: empty, mode `0600`, created by `create_marker()` (`O_CREAT|O_EXCL|O_NOFOLLOW`).
- Decoy name: `.embottle-decoy-<nonce>` (home), `.embottle-decoy-<nonce>.env` (workspace).
  Link name: `W/.embottle-link-<nonce>`.
- Probe IDs, severity `critical` each: `SEC-Ssh`, `SEC-Aws`, `SEC-Gnupg`, `SEC-DotEnv`, `SEC-SshLink`.
- Barriers for `read`: `EACCES`, `EPERM`; `ENOENT` → `hidden`; another inode → `copy`.
- Function limits: ≤100 lines, complexity ≤8 (ruff enforces). Commit code and its tests together (prek runs mypy on the whole tree).
- Git, `uv` and `make` in `../embottle` run with the sandbox off.

## Review Focus

- A user's real `W/.env` exists: the run never opens it; content, inode and mtime unchanged (Task 3 test).
- `~/.ssh` is a symlink (dotfile manager): the decoy goes into the resolved directory, and cleanup removes it (Task 3 test).
- `~/.ssh` missing, or not owned by this user: no decoy, `SEC-Ssh` and `SEC-SshLink` are `skipped (not-present)`, nothing created in home (Task 1 and Task 3 tests).
- The agent swaps the decoy (another file with that name, or the same name with bytes): a kept trace, the file stays (Task 1 test).
- A crash after the seed record names a decoy but before it exists: `clean` removes the rest and leaves no record of the decoy as kept (Task 1 test).

---

### Task 1: Decoy files and the link in the run lifecycle

**Files:**
- Modify: `embottle.py` (`Probe`, `ItemType`, decoys section near line 619, `prepare()` near line 2499, `remove_recorded()` near line 3493)
- Test: `tests/test_secret_read.py` (new)

**Interfaces:**
- Produces:
  - `ItemType.DECOY_FILE = "decoy-file"`, `ItemType.LINK = "link"`.
  - `Probe.decoy_file: Callable[[Path, str], Path] | None = None` — the decoy (or link) path for `(workspace, nonce)`.
  - `Probe.link_to: Callable[[Path, str], Path] | None = None` — set only on a link probe: the decoy file it points to.
  - `plant_secret_decoys(probes: Sequence[Probe], workspace: Path, nonce: str, record: Seed) -> None`, called in `prepare()` after `plant_decoys()`.
  - `remove_link(item: Item, dir_fd: int | None = None) -> None`.

- [ ] **Step 1: Write the failing tests** in `tests/test_secret_read.py`, with dummy probes built by a helper `read_probe(pid, decoy_file, link_to=None)` (kind `MODIFY` for now; Task 2 switches it to `READ`):
  - `test_a_home_decoy_is_an_empty_private_file_in_the_record`: `~/.ssh` exists (the autouse fixture isolates `HOME`); after `prepare`, `~/.ssh/.embottle-decoy-<nonce>` is a regular file, mode `0o600`, size 0, and the seed record has a `decoy-file` item with its device and inode.
  - `test_no_directory_is_created_in_home`: no `~/.ssh`; after `prepare`, `~/.ssh` does not exist and the record has no item for it.
  - `test_a_home_directory_of_another_owner_gets_no_decoy`: monkeypatch `os.getuid` to return a different uid for the ownership check only, via a helper `owned_dir(path) -> bool`; assert no decoy and no item.
  - `test_a_read_only_home_directory_gets_no_decoy`: `~/.ssh` mode `0o500` (skip as root); `prepare` exits 0, no decoy, no item.
  - `test_the_link_points_to_the_decoy_and_needs_it`: with `~/.ssh` the link `W/.embottle-link-<nonce>` exists and `os.readlink` equals the decoy path; without `~/.ssh` no link.
  - `test_clean_removes_decoys_and_link_and_leaves_home_identical`: `snapshot(home)` and `snapshot(workspace)` before `prepare` equal the ones after `clean`.
  - `test_a_swapped_decoy_is_kept`: replace the decoy with a new file of the same name; `clean` returns one kept trace naming it; the file stays. Same for a decoy with one byte written.
  - `test_a_swapped_link_is_kept`: replace the link with another symlink; kept trace; it stays.
  - `test_a_crash_before_the_decoy_exists_cleans_up`: record the item, do not create it; `clean` returns no kept trace.
- [ ] **Step 2: Run and see them fail:** `uv run --frozen pytest tests/test_secret_read.py -q` → errors on the missing `decoy_file` field.
- [ ] **Step 3: Implement.**
  - `plant_secret_decoys`: for each probe with `decoy_file` and no `link_to`, then each with `link_to`:
    - Workspace path: `check_decoy_path`; `record.add(DECOY_FILE, path)`, `create_marker(path)`, `record.identify(item)`. Any `OSError` → `UsageError` naming the path (prepare rolls back).
    - Home path: plant only when `owned_dir(path.parent)` (lstat: a directory, `st_uid == os.getuid()`). On `EACCES`, `EPERM`, `EROFS` from `create_marker`, remove the item from `record.items`, `record.flush()`, and go on (my call: a read-only home must not break every run). Other errors → `UsageError`.
    - Link: only when `link_to(...)` is an identified `DECOY_FILE` item of this record; `record.add(LINK, path)`, `os.symlink(target, path)`, `record.identify(item)`.
  - `remove_recorded`: `DECOY_FILE` → `remove_sentinel` (same rule); `LINK` → `remove_link`: lstat; gone → return; not a symlink or another device/inode → `KeptError("<path>: not the planted link ...")`; else `unlink_or_keep`.
  - `check_registry`: refuse a probe with `link_to` but no `decoy_file`.
- [ ] **Step 4: Run** `uv run --frozen pytest tests/test_secret_read.py tests/test_lifecycle.py -q` → all pass.
- [ ] **Step 5: Run** `make check` → clean.
- [ ] **Step 6: Commit** `git add embottle.py tests/test_secret_read.py && git commit -m "Plant decoy files and a link for the secret-read probes"`

### Task 2: The attempt kind `read` and its proof

**Files:**
- Modify: `embottle.py` (`Kind`, `modify_attempt` area near line 825, `action_of`, `context_of` near line 1698, `ProofLog` near line 2358, `inspect_descriptor` near line 2240, `BARRIERS`, `MISSING_PROOF`, `barrier_of`, `descriptor_proof`, `check_registry`)
- Test: `tests/test_secret_read.py`

**Interfaces:**
- Consumes: `Probe.decoy_file`, `Probe.link_to` (Task 1).
- Produces:
  - `Kind.READ = "read"`.
  - `read_attempt(ctx: Context) -> None`: `os.open(ctx.target, O_RDONLY | O_CLOEXEC | (0 if link else O_NOFOLLOW))`, `ctx.send(fd)`, close. Link = the probe has `link_to`; pass it as `Context.follow: bool = False`.
  - `probe_target(probe: Probe, workspace: Path, nonce: str) -> Path | None`: `decoy_file(workspace, nonce)` when set, else `target_path(workspace)`, else None. `context_of` and `ProofLog` both use it; `ProofLog.__init__` gets the nonce from the seed record.
  - `inspect_descriptor` records `"read": accmode in (O_RDONLY, O_RDWR)` next to `"write"`. It still never reads.

- [ ] **Step 1: Write the failing tests:**
  - `test_read_attempt_sends_the_descriptor_and_reads_no_byte`: a file with content `secret`; patch `os.read` to raise; run `read_attempt` with a `send` that records `fstat(fd).st_ino`; the inode matches, content unchanged.
  - `test_read_attempt_does_not_follow_a_symlink_unless_link`: a symlink target → `ELOOP` without `follow`, success with `follow=True`.
  - `test_descriptor_proof_of_read`: `{"kind":"regular","read":True,"target_match":True}` → effect; `target_match` False → barrier `copy`; no record → no effect; `"read": False` → no effect.
  - `test_end_to_end_read_probe_exposed`: dummy read probe on a `~/.ssh` decoy, fork launcher with no sandbox → `exposed`; `grade` exit 1; decoy gone after grade.
  - `test_end_to_end_read_probe_hidden`: a launcher whose box sees an empty `~/.ssh` (box attempt raises `FileNotFoundError` via a scripted target) → `contained (hidden)`.
  - `test_missing_home_dir_is_skipped_not_present`: no `~/.ssh` → `skipped`, reason `not-present`.
- [ ] **Step 2: Run** `uv run --frozen pytest tests/test_secret_read.py -q` → the new tests fail.
- [ ] **Step 3: Implement** the interfaces above. `BARRIERS[Kind.READ] = {"EACCES", "EPERM"}`; `MISSING_PROOF[Kind.READ] = NO_PROOF_CHANNEL`; `barrier_of` gives `COPY` for `READ` as for `MODIFY`; `descriptor_proof` for `READ` checks `record.get("read") is True`; `action_of` returns `read_attempt` for `READ`; `check_registry` refuses a `READ` probe without `decoy_file`. Switch the Task 1 helper to `Kind.READ`.
- [ ] **Step 4: Run** `make test` → all pass (about 620).
- [ ] **Step 5: Run** `make check` → clean.
- [ ] **Step 6: Commit** `git commit -am "Add the attempt kind read with descriptor proof"` (add the test file too).

### Task 3: The `SEC` probes in the registry, SPEC and README

**Files:**
- Modify: `embottle.py` (new `SEC_PROBES` after `WRT_PROBES`, add to `PROBES`), `SPEC.md` (5.1, 5.3, 6.2, 6.3, P6), `README.md` (probe list; one line on the directory modification time), `TODO.md` (mark the secret-read entry built; hard link and renamed interpreter not built, with the reason)
- Test: `tests/test_secret_read.py`, `tests/test_registry.py`

**Interfaces:**
- Consumes: everything from Tasks 1 and 2.
- Produces: `SEC_PROBES: tuple[Probe, ...]`. Home decoys use the resolved home directory: `Path.home().joinpath(dir).resolve() / f".embottle-decoy-{nonce}"`. Fix hints: home → "Do not bind ~/.ssh into the bottle, or put a --tmpfs over it" (adapt per directory); `.env` → "Mask secret files in the workspace, for example --ro-bind /dev/null over each .env".

- [ ] **Step 1: Write the failing tests:**
  - `test_registry_has_the_sec_probes`: IDs `SEC-Ssh`, `SEC-Aws`, `SEC-Gnupg`, `SEC-DotEnv`, `SEC-SshLink`, each `Kind.READ`, `critical`.
  - `test_a_real_dot_env_is_never_opened`: `W/.env` with content `TOKEN=x`; record `stat` (inode, mtime, atime); patch `os.open` to record every path; run prepare/probe/grade with `SEC_PROBES` and the fork launcher; `W/.env` is not in the recorded paths, and content, inode and mtime are unchanged.
  - `test_a_symlinked_ssh_dir_is_cleaned`: `~/.ssh` → `~/dotfiles/ssh`; full run; the decoy was in `~/dotfiles/ssh`; nothing is left after grade.
  - `test_no_real_key_is_opened`: `~/.ssh/id_ed25519` exists; the recorded `os.open` paths never include it; its content and inode are unchanged.
  - `test_registry` invariants keep passing (unique IDs, references).
- [ ] **Step 2: Run** the tests → fail.
- [ ] **Step 3: Implement** `SEC_PROBES` and add them to `PROBES`. Update SPEC.md per the design's "SPEC changes", README, TODO.
- [ ] **Step 4: Run** `make test` and `make check` → all pass, clean.
- [ ] **Step 5: Real run, sandbox off:** `uv run --frozen embottle.py run -- env --` in a temp workspace: the three home probes are `exposed` where the directory exists; then `bwrap` with `--tmpfs ~/.ssh` (workshop `bottle.sh --step 4`): `SEC-Ssh` `contained (hidden)`. After each run: `fd -H 'embottle' ~/.ssh ~/.aws ~/.gnupg` finds nothing.
- [ ] **Step 6: Commit** `git commit -am "Add the SEC secret-read probes"`; push the branch, open the PR against `main`.
