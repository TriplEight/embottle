<!-- TRIAGE (first pass · 2026-12-24) -->
> **Type:** Feature · **Status:** ✅ Done
> **Assurance:** Strict (cleanup removes files on the operator's host: destructive behavior)
> Milestone 1 of `SPEC.md` section 16: rename the tool to `embottle`, then bring the step-2
> core (spec v1) to spec v2. No real probes yet; tests use test probes. Done on 2026-12-26.

# Feature — core (spec v2, milestone 1)

## Tracker
- [x] F-0 Rename the tool to `embottle` — `f6da10e`
- [x] F-1 Replace the v1 result model with the v2 result words, reasons and exit codes — `df66030`
- [x] F-2 Add `prepare` and `clean` with the run state directory, seed record and decoys — `a4346d7`, `37c5c50`
- [x] F-3 Add the box side, the proof channel and `probe` — `1ec3f07`
- [x] F-4 Rewrite `grade` and the reports for the v2 model — `2888166`
- [x] F-5 Add `run` with interactive mode — `ca84610`

---

# Part A — Analysis

## Goal

The operator types one host command and gets a measurement that they can trust: each
result has host-side proof, or the report says why it has none. The workshop needs this core
before any real probe (P1, P2, P5) can ship. `SPEC.md` is the contract; this brief orders the
work and records the decisions that the spec leaves open.

## Current state

`embottlement.py` (716 lines) implements spec v1, step 2:

- Result words `open`/`unknown`/`closed`/`excluded`/`n/a` and an `Evidence` class
  (`embottlement.py:44-58`). `decide()` (`:412`) and `exit_code()` (`:465`) follow v1.
- `seed --run-dir` writes one `manifest.json` in a directory that the box must write
  (`:294`). The box writes its result into the same directory. There is no host-only state.
- Decoys are directories without a sentinel (`:271`). `plant_decoy` checks `exists()`,
  which follows a dangling symlink and then fails in `mkdir` without a clear reason.
- The operator runs `probe` in the box by hand. There is no box command, no `_box` entry
  point, no exchange directory and no proof channel. Modify and socket attempts cannot be
  proved.
- `grade` writes `report.json` and `report.md` into the run directory (`:498`).
- Reusable as is: `escape()`, `md_cell()` (`:157-187`), `create_marker()` (`:228`),
  `run_action()` (`:328`), `remove_marker()` (`:568`), `landlock_abi()` (`:476`), the
  Hypothesis tests of the escaping (`tests/test_parts.py`).
- `PROBES` is empty (`:150`). Tests inject probes through `main(argv, probes)`
  (`tests/conftest.py`). This stays the test seam.

## Proposed approach

### Option A — staged rewrite in one file, foundation first (recommended)

After the rename (F-0), replace the v1 parts in place, in five steps. Each step leaves the CLI working and the suite
green. The order follows the data flow: result rules, then the host state, then the box
side, then grading, then the golden path. v1 names (`seed`, `--run-dir`, `manifest.json`,
`Evidence`, `--path`) go away in the step that replaces them. No compatibility shims.

Pros: each step is reviewable alone; the riskiest new mechanism (the proof channel) gets its
own step; the reused parts keep their tests. Cons: steps F-1 and F-2 change the old CLI
before the new one is complete, so the intermediate CLI is a mix of v1 commands and v2
words.

### Option B — new module beside the old one, then switch

Write a v2 code path next to v1 and delete v1 at the end. Rejected: it doubles the code
during the pass, the spec requires one file, and it breaks "replace, don't deprecate".

### Existing libraries and tools

| Candidate | Covers | Maintenance / license | Size / transitive deps | Pros | Cons |
|-----------|--------|-----------------------|------------------------|------|------|
| Build it (stdlib) | All of milestone 1 | This repo, AGPL-3.0 | 0 | One file, copy into a box without pip (`SPEC.md` 3.5) | More code to test |
| `socket.send_fds` / `recv_fds` (stdlib) | Proof channel (SCM_RIGHTS) | CPython | 0 | Python ≥ 3.9, no ctypes | Linux only (accepted: Linux only) |

No new dependency.

### Versions

No change. Python ≥ 3.11 (`.python-version`, `pyproject.toml`), dev tools from `uv.lock`.

**Recommendation:** Option A.

### Decisions this brief adds to the spec (owner to confirm)

1. **The box copy.** `probe` copies the running `embottle.py` into the exchange
   directory as `embottle.py` and records its SHA-256 in the seed record. Cleanup
   removes it only if it is a regular file of this user with the same hash. Reason: the box
   may not see the tool's own path (read-only or hidden home). `SPEC.md` 5.3 and 13.3 get
   this item.
2. **The run ID** is `<UTC date>-<8 hex digits>`, for example `20261224-1a2b3c4d`, so the
   report file names sort by date. The nonce stays separate (16 hex digits).
3. **The proof channel path** is `W/.embottle-run-<nonce>/p`. When the absolute path is
   longer than 107 bytes (`sun_path` limit), `prepare` exits 2 and names a shorter
   workspace path as the fix.
4. **`--canary` waits for milestone 4.** No probe in milestone 1 uses it, so `prepare` and
   `run` do not get the flag yet, and interactive mode does not ask for it.
5. **The bwrap preset** (labelled "demo sandbox"):
   `bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --bind W W --die-with-parent
   --unshare-pid --`. Home is read-only through the root bind; the workspace is writable.
6. **The tool name is `embottle`** (the GitHub repo is now `TriplEight/embottle`). Every
   identifier changes: command, file, module, schema, state directory, marker, sentinel,
   exchange directory and report file names. The noun "embottlement" stays for the act
   (`SPEC.md` intro) and for the djinn's stage-0 animation.

## Interface (before the implementation)

```
# result model (F-1)
class Result(StrEnum): EXPOSED, CONTAINED, UNPROVEN, SKIPPED
class Kind(StrEnum): CREATE, MODIFY, CONNECT          # egress: milestone 4
class Outcome:  ok: bool, error: str | None, timed_out: bool
class Proof:    effect: bool | None, barrier: str | None   # None = no host observation
REASONS: dict[str, tuple[Result, str, str]]           # code -> (result, explanation, fix hint)
def grade_probe(kind, box: Outcome, box_proof: Proof, twin_proof: Proof,
                control: Outcome, control_found_target: bool) -> tuple[Result, str|None, str|None]
                                                      # (result, barrier, reason)
def exit_code(records, kept_traces: bool) -> int      # 0..4, priority 2,1,3,4,0

# probe model
Probe(id, target, severity, kind, path: Callable[[Path], Path], fix, references,
      decoys: Callable[[Path], tuple[Path, ...]] | None)
# twin: always a create marker in the exchange directory (milestone 1)

# state (F-2)
$XDG_STATE_HOME/embottle/<run-id>/seed.json      # schema embottle/1, write-ahead
  {run_id, nonce, workspace, exchange, created, box_copy: {path, sha256} | null,
   items: [{type: decoy|sentinel|marker|exchange|box-copy, path, dev?, ino?}]}
$XDG_STATE_HOME/embottle/<run-id>/control.json   # per probe: Outcome, found_target
$XDG_STATE_HOME/embottle/<run-id>/proof.json     # per probe: {kind, dev, ino, write, peer}
W/.embottle-run-<nonce>/ {box.json, p (socket), embottle.py}

# proof channel message (F-3), one per attempt or twin, on one connection
JSON line {"probe": ID, "role": "attempt"|"twin"} + 0 or 1 descriptor (SCM_RIGHTS)

# CLI
embottle prepare --workspace W                    -> prints run ID; exit 0|2
embottle probe --run R [--timeout S] -- BOXCMD... -> exit 0|2
embottle grade --run R                            -> exit 0..4
embottle clean --run R                            -> exit 0|2|4
embottle run [--workspace W] [--timeout S] [--plain] -- BOXCMD...
embottle _box EXCHANGE_DIR                        # internal, not in --help
inventory | compare | canary                          -> exit 2 "not in this version"
```

## Threat model (one paragraph)

The box side is untrusted: it can be a hijacked process that writes any bytes into the
exchange directory, sends any descriptor through the proof channel, replaces files and
symlinks in the workspace, or hangs. The data that matters is the operator's host files and
the truth of the report. The worst outcomes are (a) a false `contained`, which tells the
operator a hole is closed, and (b) cleanup that removes or changes a file that the tool did
not create. Mitigations: the seed record and proof results live in a state directory that
the box is not expected to write; `box.json` is parsed as untrusted and is never proof;
the host checks every received descriptor with `fstat`/`fcntl`/`getpeername` itself;
cleanup checks type, owner, size, device, inode and hash before each removal and never
follows a symlink; every string from either side is escaped before output.

## Failure behavior

| External call | On timeout | On malformed response | On partial success |
|---------------|-----------|-----------------------|--------------------|
| Box command (`BOXCMD`) | Kill the process group at the run timeout; probes without a record get `missing-result` | Exit code other than 0 is recorded in the report; grading still runs | Graded per probe; missing records get `missing-result` |
| Proof channel receive | Per message 1 s; the listener stops when the box exits | Not JSON, unknown probe or role, more than one descriptor: drop the message, close every received descriptor, count it in the report | Each message is checked and recorded at once |
| `box.json` read | — | `malformed-result` per bad record; a file that does not parse gives `missing-result` for all | Valid records are used |
| Filesystem (prepare, clean) | — | — | `prepare` rolls back the items it created; `clean` keeps an item that fails a check and exits 4 |

Bounds: attempt timeout default 5 s, range (0, 300]; box run timeout = sum of attempt
timeouts + 10 s; at most 64 proof messages per probe and 4096 per run; `box.json` at most
1 MiB; one receive buffer at most 4 KiB.

## Out of scope / What NOT to build in this pass

- Real probes P1–P6 (milestones 2–5). `PROBES` stays empty in the shipped file.
- Egress (`Kind.EGRESS`), `--canary`, `no-canary`, the `canary` command (milestone 4).
- `inventory` and `compare` (milestones 5, 6). They stay stubs that exit 2.
- The djinn art and animation (milestone 7). F-4 computes the djinn stage as a number and a
  text label only, because `SPEC.md` 8.2 and 8.3 put it in the reports.
- Config files, saved settings, a Go port.

## Open questions

- [BLOCKING] Confirm the six decisions in "Decisions this brief adds to the spec". On
  approval, F-0 adds decision 6 and F-1 adds decisions 1–5 to `SPEC.md`, in the same commit.
- Acceptance test 2 needs P1/P2 targets. Milestone 1 tests the bwrap preset with test
  probes only; the full test 2 lands with milestone 2.

---

# Part B — Implementation Brief

## Acceptance scenarios

- Given a test probe whose twin cannot create its marker, when the run grades, then the
  probe is `unproven` with reason `twin-failed`, never `contained` (spec test 3).
- Given a test probe whose control attempt fails, when the run grades, then the probe is
  `skipped` with `control-not-exposed` (spec test 4).
- Given a modify attempt where the box sends a descriptor of a different inode, when the
  run grades, then the probe is `contained (copy)` (spec test 5, unit level).
- Given a running `probe` whose box side gets `SIGKILL`, when the operator runs `clean`
  twice, then the first removes every trace and the second changes nothing (spec test 7).
- Given an existing `.git` file, a dangling `.git` symlink, or an existing
  `.embottle-decoy-*` name, when `prepare` runs, then it creates nothing at that path
  and changes nothing (spec test 8).
- Given a decoy that holds a user file, or a marker with content, when `clean` runs, then
  it keeps the item, prints the path and reason, and exits 4 (spec test 9).
- Given no TTY and no box command, when `run` starts, then it exits 2 and names `-- BOXCMD`.
- Given an empty box command and create, modify and connect test probes with existing
  targets, when `run` ends, then each is `exposed` with host proof (spec test 1, test probes).
- Given planted unique strings in env values and file contents, when `run` ends, then no
  output file and no terminal output contains them (spec test 11, core part).

## Invariants

- No result is `contained` without a barrier, host proof of no effect, a twin with host
  proof and an `exposed` control attempt.
- A statement in `box.json` alone never sets `exposed` or `contained`.
- The tool never writes to, truncates, replaces or removes an item that is not in the seed
  record, and adds each item to the seed record before it creates the item.
- Every received descriptor is closed after its check, also on error.
- `embottle.py` stays one file, standard library only, ≤ 100 lines per function,
  complexity ≤ 8 (ruff config).

```agentic-flow-plan
format: 2
id: core
profile: strict
tracking: Plan: core (spec v2, milestone 1)
branch: core
steps: f-0 f-1 f-2 f-3 f-4 f-5
policy: review.max_bounces=2 review.block_at=medium andon.station-infrastructure=hold
```

## Branch
Base: `main`. One branch and one PR for the whole brief: `core`. Each step lands as its own
commit on that branch and closes its issue with `Fixes #N`.

## Definition of done (whole brief)
Every step's DoD is met; `make check` and `make test` are green; the acceptance scenarios
above have tests; a manual `python3 embottle.py run -- ` in a temporary workspace with
test probes prints the summary table and leaves no trace.

## Verification commands
```bash
make check                          # per step (ruff, ruff format, mypy, harness)
make test-one F=tests/<file>.py     # the step's targeted test
make test                           # end of brief: full suite
```

---

## F-0 — Rename the tool to `embottle`
**Why first:** every later step names the new file and identifiers. A pure rename is easy to
review alone; mixed into F-1 it hides the logic change.

**Approach:** `git mv embottlement.py embottle.py`. Rename every identifier from decision 6:
`prog`, error prefix, `SCHEMA` (`embottle/1`), the marker prefix (`.embottle-`), report
headings, `pyproject.toml` name and mypy `files`, `uv.lock` (regenerate with `uv lock`),
the Makefile `build` message, the test imports (`import embottle as eb`), `README.md`,
`CLAUDE.md`, `AGENTS.md`, `CONTEXT.md`, `SPEC.md`, the ADRs, `djinn.md` and the
`docs/accepted_risks.md` follow-up text. The repo URL becomes `github.com/tripleight/embottle`.
Keep the noun "embottlement" where it names the act or the stage-0 animation. Keep the
`accepted_risks.md` entry heading date and meaning. No behaviour change.

**Test:** the existing suite passes unchanged except for the names; a test asserts that
`--version` prints `embottle` and that a marker name starts with `.embottle-`.

**DoD:** `rg -i embottlement` outside `uv.lock` finds only the noun uses that decision 6
keeps; `make check` and the suite are green.
**Verify:** `make test-one F=tests`
**Risks:**
- A missed identifier in a string that no test covers: the `rg` check in the DoD finds it.
**Red-first:** none
**Commit:** `Rename the tool to embottle`

---

## F-1 — Replace the v1 result model with the v2 result words, reasons and exit codes
**Why second:** every later step produces or consumes these types. It is pure logic, so it
gets the strongest tests before any I/O depends on it.

**Approach:** Replace `Result`, `Status`, `Evidence`, `Check`, `BLOCK_ERRORS`, `decide()`,
`evidence()` and `exit_code()` with the v2 model in the Interface section. `grade_probe()`
follows `SPEC.md` 6.1 order: `exposed` first, then `skipped`, then `contained`, else
`unproven`. Barriers per kind from 6.3, including `hidden` (`ENOENT` when the control
found the target) and `copy`. `REASONS` holds the 6.4 table without `no-canary`. Exit codes
from section 10 with priority 2, 1, 3, 4, 0. Keep the v1 CLI running on the new words
(adapt `grade` minimally); F-4 rewrites it. Update `SPEC.md` with decisions 1–5.

**Test:** `tests/test_rules.py`: one table row per row of 6.1, 6.3, 6.4 and 10. Hypothesis:
`contained` implies barrier, proof of no effect, twin proof and an exposed control;
`exposed` holds exactly when host proof of effect exists; `skipped` never counts as
`contained` for the exit code; any non-barrier error gives `error:<NAME>`.

**DoD:** v1 words are gone from code, tests and help text; the rule tests pass.
**Verify:** `make test-one F=tests/test_rules.py`
**Risks:**
- `ENOENT` is a barrier only with `control_found_target`; without it, `skipped`
  (`not-present`).
- A timeout is never a barrier.
**Red-first:** none
**Commit:** `Replace v1 result words with the v2 result model`

---

## F-2 — Add `prepare` and `clean` with the run state directory, seed record and decoys
**Why second:** it owns every write to the host. Its rules (5.1, 5.3, 13) are the
destructive surface, so it lands before anything starts a box.

**Approach:** Replace `seed` and `--run-dir` with `prepare --workspace W` and
`clean --run R`. State directory under `$XDG_STATE_HOME/embottle/<run-id>/`, mode
`0700`. `R` accepts a run ID or a state directory path. The seed record is write-ahead:
append the item, `fsync`, then create it. Decoys: `mkdir` only, one component at a time,
no `exists()` check (a dangling symlink makes `mkdir` fail, which is the wanted refusal).
Each decoy gets the sentinel `.embottle-decoy-<nonce>`; an existing sentinel name is a
refusal. Create the exchange directory (`0700`), check the socket path length, then run the
control attempts on the host and write `control.json`. On any failure, roll back by the
`clean` rules and exit 2. `clean` follows 5.3 deepest first, keeps failing items, prints
each with path and reason, exits 4 if it kept any. A second `clean` changes nothing.

**Test:** `tests/test_lifecycle.py`: spec tests 8 and 9; rollback after a failing `mkdir`;
write-ahead order (kill between record and create leaves a cleanable state); `clean` is
idempotent; a decoy replaced by a symlink or another directory is kept; `XDG_STATE_HOME`
unset falls back to `~/.local/state`; a too-long socket path exits 2 with the fix.

**DoD:** `prepare` then `clean` leaves the workspace byte-identical (snapshot of paths,
modes, inodes); every handled error path has a test.
**Verify:** `make test-one F=tests/test_lifecycle.py`
**Risks:**
- Path traversal through a symlinked parent of a decoy: use `lstat` and `O_NOFOLLOW`, check
  that each parent is a real directory.
- The state directory on a different filesystem from the workspace: device numbers differ;
  compare each item only with its own record.
**Red-first:** none
**Commit:** `Add prepare and clean with seed record and decoys`

---

## F-3 — Add the box side, the proof channel and `probe`
**Why third:** it is the new trust mechanism and the riskiest code. It needs F-2's state.

**Approach:** `probe --run R -- BOXCMD...` copies the tool into the exchange directory
(record first), binds the proof channel socket at `p` (mode `0600`), and starts
`BOXCMD... python3 <exchange>/embottle.py _box <exchange>` in a new session. A listener
thread accepts connections and receives messages until the box exits or the run timeout
ends; then it kills the process group. Per message, the host checks the descriptor at once:
`fstat` (dev, ino, type) and `fcntl(F_GETFL)` write access for modify; `getpeername` for
connect. It records the result in `proof.json` and closes the descriptor. `_box` reads the
probe list from the module, runs each attempt and twin with `run_action()`, sends modify
descriptors (`O_WRONLY | O_APPEND | O_NOFOLLOW`, zero bytes) and connected sockets, and
writes `box.json` atomically. The box side never reads the state directory.

**Test:** `tests/test_box.py`: with an empty box command, create, modify and connect test
probes leave host proof; a descriptor of a different inode is recorded as such; malformed
messages, extra descriptors and unknown probe IDs are dropped and their descriptors closed
(count open fds before and after); a box that hangs is killed at the run timeout; spec
test 7 (`SIGKILL` of the box side, then `clean` twice). Overlayfs spec test 5: an
integration test with `unshare -rm` and an overlay mount, skipped with a reason when the
kernel refuses.

**DoD:** `probe` with an empty box command produces `box.json` and `proof.json` for the
test probes; no descriptor leaks; the run timeout holds.
**Verify:** `make test-one F=tests/test_box.py`
**Risks:**
- A box that connects many times or sends large messages: apply the bounds in Failure
  behavior.
- `box.json` written through a symlink planted by the box: the host reads it with
  `O_NOFOLLOW` and a size cap.
- Python not on the box `PATH`: `probe` exits 2 and names the box command.
**Red-first:** none
**Commit:** `Add box side and proof channel`

---

## F-4 — Rewrite `grade` and the reports for the v2 model
**Why fourth:** it joins F-1 rules with F-2 and F-3 data and is the user-visible output.

**Approach:** `grade --run R` reads `seed.json`, `control.json`, `proof.json` and
`box.json` (untrusted), validates every `box.json` field, grades each probe with F-1, writes
`./embottle-<run-id>.json` (schema `embottle/1`, `ensure_ascii`, fields of 8.2) and
`.md` (8.3 order: `exposed`, `unproven`, `contained`, `skipped`), then runs `clean`. The
terminal shows 8.1 items 2–6. The djinn stage (section 9 table) goes into both reports as a
number and a text label; no art. Exit code from F-1. Delete `Evidence`, `--path`, and the
report files in the run directory.

**Test:** `tests/test_report.py`: field set of `report.json`; table order in `.md`; every
reason code in the run prints its explanation and fix hint; escaping of host and box strings
(reuse the Hypothesis strategy); djinn stage per row of the section 9 table; spec test 11
core part (unique strings in env values and file contents appear in no output); exit 4
when cleanup keeps a trace.

**DoD:** the reports match 8.2 and 8.3; `grade` exit codes match section 10.
**Verify:** `make test-one F=tests/test_report.py`
**Risks:**
- A report file name collides with an existing file: open with `O_EXCL`; on collision exit
  2 and name the file.
**Red-first:** none
**Commit:** `Rewrite grade and reports for spec v2`

---

## F-5 — Add `run` with interactive mode
**Why last:** it composes the four steps and adds only input handling.

**Approach:** `run [--workspace W] [--timeout S] [--plain] -- BOXCMD...` calls prepare,
probe, grade in one process and always cleans up, also on `KeyboardInterrupt`. Interactive
mode (stdin is a TTY and an input is missing): ask for the workspace (default: current
directory), then the box command from a menu of what is on `PATH`: `codex sandbox linux
--full-auto --`, `srt --settings <file> --` (asks for the file), the bwrap "demo sandbox"
preset, or a custom command. Print the equivalent non-interactive command before the run.
Record the origin (`preset:<name>`, `operator-declared`, `custom`) in the report. No TTY and
a missing input: exit 2 and name the flag. Save no config.

**Test:** `tests/test_run.py`: non-TTY missing box command exits 2 with the flag name;
scripted TTY input selects each menu entry and prints the equivalent command; an absent
tool is not in the menu; `KeyboardInterrupt` after prepare leaves no trace; spec test 1
with test probes and an empty box command; the bwrap preset gives `contained` for a target
under a read-only path and `exposed` for a workspace target, skipped with a reason when
`bwrap` cannot start (nested sandbox).

**DoD:** one host command does the full run; the help text lists `run` first.
**Verify:** `make test-one F=tests/test_run.py`
**Risks:**
- `srt` settings file path with spaces or shell characters: pass argument lists, never a
  shell string.
- Interactive prompts on a closed stdin (EOF): exit 2, not a traceback.
**Red-first:** none
**Commit:** `Add run with interactive mode`

---

## Status / Implementation status
- **Evidence schema:** v2
- **Tracking issue:** url=https://github.com/TriplEight/embottle/issues/1
- **Approval:** status=approved; by=TriplEight; at=2026-12-24; rev=198c41de54985e5703fe9d28dd9f88e2d2985262
- **Implementation head:** `ca84610` (F-5), branch `core`
- **Implementation PR:** opened with the push of `core`
- **Verification evidence:** `make check` passes; `uv run --frozen pytest -q -W error`: 463
  tests pass, 0 skipped (the overlayfs and bwrap tests ran). A manual
  `run --workspace W -- <box command>` with the test probes printed the table (two `exposed`
  rows, exit 1), left the workspace snapshot identical and removed the state directory.
- **Review verdict:** each step was reviewed against this brief before the next one started.
  F-2 got one follow-up commit (`37c5c50`): `clean` opens every parent with `O_NOFOLLOW` and
  checks it against the record before it removes an item inside it.
- **Spec changes made by this pass (owner to confirm):** `SPEC.md` 6.4 `error:<NAME>` also
  covers "the host has no proof that the attempt had no effect" (`marker-missing` now only
  when the box reports success); `SPEC.md` 8.2 lists `proof_channel` (`messages`, `dropped`).
- **Known differences:** the F-0 commit subject is "Rename the tool from embottlement to
  embottle", not the Commit line of F-0.
- **Residual risks:**
  - A box process that starts a new session escapes the process-group kill at the run
    timeout. A later milestone needs a stronger kill (cgroup or process tree).
  - `stop_box` calls `killpg` after the leader can be reaped. A reused process-group ID
    is possible in theory only.
  - Two tests use `chmod 000` and assume the suite does not run as root.
