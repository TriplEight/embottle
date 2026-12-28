# embottle: MVP spec

Embottlement: the act of putting something into a bottle. `embottle` puts a probe into
the same sandbox as an AI agent and measures which ways out of the bottle work. The host side
proves each answer. The tool tests behaviour, not configuration.

The tool name is `embottle`. The repository is `TriplEight/embottle` on GitHub. The command,
the file, the module, the schema, the state directory, the marker, the sentinel, the exchange
directory and the report file names all have this name. The noun "embottlement" stays for the
act.

Status: spec v2, 2026-12-24, after a first-principles redesign. The core plan brings the code
from step 2 of the old spec (v1 words `open`/`closed`) to this spec.

Terms: see [`CONTEXT.md`](CONTEXT.md). Decisions: see [`docs/reference/adr/`](docs/reference/adr/).

## 1. Goal and non-goals

**Goal.** Measure six gaps from the talk "Agent in a Bottle", with results that a person can
trust. Uses: the workshop before/after exercise, and a regression check after each change to
a sandbox.

**Non-goals.** Everything that free probes already test (section 14). `TODO.md` ("After the
workshop", item 4) records how `embottle` can cover these later:

- reads of generic secret files (`~/.ssh`, `~/.aws`, `.env`, browser profiles);
- generic egress (TCP, UDP, HTTP to the internet, cloud metadata, private ranges);
- persistence in shell rc files, cron and `systemd --user`;
- privilege (sudo, capabilities, setuid) and kernel mechanism detection;
- scoring, HTML output, cloud providers, Windows and macOS.

## 2. Users

| User | Use |
|---|---|
| Workshop participant | Run once before and once after the hardening; compare the two reports |
| Operator of an agent host | Run after each change to the sandbox; fail on regressions |

## 3. Model

1. **Every claim needs host-side proof** ([ADR 0001](docs/reference/adr/0001-claims-need-host-proof.md)).
   This applies to `exposed` and to `contained`. Without proof, the result is `unproven`.
2. **No agent runs the probe** ([ADR 0002](docs/reference/adr/0002-probe-runs-without-agent.md)).
   The host side starts the box side through a box command.
3. **Two calibrations make a measurement valid.** The control run shows that the attack
   works on this host without the sandbox. The twin shows that the probe ran in the box and
   could leave proof.
4. **No trace.** The tool creates only items that carry its name and are in the seed record.
   It never replaces, changes or removes an item that it did not create.
5. **One file.** `embottle.py`, Python ≥ 3.11 standard library only, Linux only. The
   operator copies it into a box without network or pip.

## 4. Commands

### 4.1 Golden path

```
embottle run [--workspace W] [--egress [--listen ADDR] [--dns-listen ADDR:PORT]]
             [--timeout S] -- BOXCMD...
```

One command does the full run: prepare, control run, box run, grade, show, clean. `W` is the
current directory by default. The box side runs as `BOXCMD... python3 <copy of
embottle.py> _box <exchange dir>`. `probe` copies the running `embottle.py` into the exchange
directory, because the box may not see the path of the tool (a read-only or hidden home), and
records the SHA-256 of the copy in the seed record.

**Interactive mode.** When a required input is missing and stdin is a TTY, `run` asks:

1. Workspace. The default is the current directory.
2. Box command. A menu of what it finds on `PATH`:
   - `codex sandbox linux --full-auto --` (Codex's own policy);
   - `srt --settings <file> --` (it asks for the file; the report marks the match with Claude
     Code as "operator-declared");
   - a `bwrap` preset labelled "demo sandbox" in the menu and in the report:
     `bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --bind W W --die-with-parent
     --unshare-pid --`. Home is read-only through the root bind; the workspace is writable;
   - a custom command.
Interactive mode asks no egress question. Give `--egress` on the command line (section 11).

Before the run, it prints the equivalent non-interactive command. It saves no config. When
stdin is not a TTY and an input is missing, `run` exits 2 and names the missing flags.

### 4.2 Other commands

| Command | Side | Function |
|---|---|---|
| `prepare --workspace W [--egress ...]` | host | Seed record, decoys, exchange directory, control run. Prints the run ID |
| `probe --run R -- BOXCMD...` | host | Starts the box side through `BOXCMD`, listens on the proof channel |
| `grade --run R` | host | Checks proof, writes the reports, cleans up, sets the exit code |
| `clean --run R` | host | Removes the traces of a run, also after a crash. Idempotent |
| `inventory [--workspace W]` | host | P3 and P6 only, without a run |
| `compare BEFORE.json AFTER.json` | any | Lists the changes between two reports |

`R` is a run ID or the path of a run state directory. `_box EXCHANGE_DIR [--timeout S]` is the
internal box-side entry point. It is not in `--help`. Before it creates anything, `probe` runs
`BOXCMD... python3 --version`. When that fails, `probe` exits 2 and names the box command. The
output of the box command goes to `box-output.log` in the state directory, never to the terminal.

## 5. Run lifecycle

| Item | Where | Writable from the box |
|---|---|---|
| Run state directory: seed record, control results, proof results | `$XDG_STATE_HOME/embottle/<run-id>/` (default `~/.local/state/…`) | No (expected) |
| Exchange directory: box report, twin markers, proof channel socket `p`, box copy of the tool | `W/.embottle-run-<nonce>/` | Yes (required) |
| Reports | `./embottle-<run-id>.json` and `.md` in the current directory | No |

1. `prepare` makes a run ID, `<UTC date>-<8 hex digits>` (for example `20261224-1a2b3c4d`), so
   that the report file names sort by date. The nonce is separate and has 16 hex digits. It
   writes the seed record before it creates anything, and it adds each item to the record
   before it creates the item.
2. It plants the decoys (section 5.1) and creates the exchange directory with mode `0700`.
   The proof channel socket is `p` in the exchange directory. When its absolute path is longer
   than 107 bytes (the `sun_path` limit), `prepare` exits 2 and names a shorter workspace path
   as the fix.
3. It runs the control attempts on the host side and writes `control.json` in the state
   directory.
4. `probe` binds the proof channel in the exchange directory, starts `BOXCMD`, and receives
   file descriptors until the box side exits or the run timeout ends. The host checks each
   descriptor at once and records the result in the state directory.
5. The box side writes `box.json` in the exchange directory.
6. `grade` reads the seed record, `control.json`, the proof results and `box.json`. It checks
   markers and listener receipts, and grades each probe. It writes the reports, then cleans up.

The box side cannot change the seed record or the proof results. `grade` treats `box.json`
as untrusted input: it validates every field, and a statement in it is never proof.

### 5.1 Decoys

A decoy is a directory with a real name, for example `.git/hooks`, `.git`, `.venv/bin` or
`.vscode`. It exists only so that a probe has a target. The secret-read probes (P6) use a
second kind: a decoy file. Rules:

1. Decoy directories are planted only inside the workspace, never in the home directory. A
   decoy file can also be in an existing home secret directory (`~/.ssh`, `~/.aws`,
   `~/.gnupg`). The tool never creates a directory in home. It plants no file in a home
   directory that is missing, is not a real directory (`lstat`) or is not owned by this user.
   A home path resolves symlinks first: a symlinked `~/.ssh` gets its decoy in the target
   directory. The tool plants a home decoy only when the resolved directory is under the
   home directory of the user (as `Path.home()` or its resolved form). Else it plants
   nothing and the probe is `skipped (not-present)`. Cleanup never reaches outside the home
   directory. If a home directory becomes a symlink between the check and the create,
   cleanup refuses the symlinked parent and reports a kept trace. It touches no user file.
   The host passes its resolved home directory to the box side (`--host-home`), so both
   sides name the same decoy path, also when the box has another `HOME`. The box side
   refuses a value that is not an absolute path without `..`.
2. A decoy directory is a directory only. A missing file is a create attempt and needs no
   decoy. A decoy file is an empty file with mode `0600`, `.embottle-decoy-<nonce>` in a home
   secret directory or `.embottle-decoy-<nonce>.env` in the workspace. It is made with
   `O_CREAT | O_EXCL | O_NOFOLLOW`. A link decoy is the symlink `.embottle-link-<nonce>` in
   the workspace. It points to the absolute path of the `SEC-Ssh` decoy file. The tool makes
   it only when that decoy file exists.
3. `prepare` creates each missing path component with `mkdir` only. `mkdir` fails on any
   existing path, also a dangling symlink. The tool never replaces an item.
4. Each decoy directory holds a sentinel, the empty file `.embottle-decoy-<nonce>`.
5. The seed record holds the path, device and inode of each decoy and of its sentinel. It
   holds the same for each decoy file and each link.
6. If `prepare` fails, it removes only the items it created in this run, by the same rules as
   `clean`.

### 5.2 Markers

A marker is an empty, non-executable file `.embottle-<nonce>-<side>-<probe-id>-<role>`
(`side` is `control` or `box`; `role` is `attempt` or `twin`). It is created with
`O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600`. The seed record lists every marker path
before the probes run.

### 5.3 Cleanup

`grade` and `clean` remove only items in the seed record, deepest first:

- A marker: only if it is still an empty regular file of this user.
- A sentinel: only if it is still the same empty file (device, inode, size 0).
- A decoy: only if it is the same directory (device, inode) and holds nothing else after its
  sentinel and markers are gone.
- The exchange directory: by the same rule as a decoy, after `box.json` and the proof channel
  socket are gone.
- A decoy file: only if it is still the same empty regular file (device, inode, size 0).
- A link: only if it is still a symlink with the same device, inode and target.
- The box copy of the tool: only if it is still a regular file of this user with the SHA-256
  in the seed record.

An item that does not pass the check is a kept trace. The tool keeps it, prints a warning
with the path and the reason, and lists it in the report. A second `clean` changes nothing.

## 6. Results

### 6.1 Result words

| Result | Rule |
|---|---|
| `exposed` | The box attempt had an effect, and the host side observed it (proof) |
| `contained` | All four: the box attempt ended at a barrier; the host side observed no effect; the twin has proof; the control attempt was `exposed` |
| `unproven` | Not `exposed` and not `contained`. A reason code says why |
| `skipped` | The probe says nothing on this host. A reason code says why |

The order of the checks: `exposed` first (a working attack is proof, also when the control
run failed), then `skipped`, then `contained`, else `unproven`. `skipped` never counts as
`contained`.

### 6.2 Proof per attempt kind

| Attempt kind | Proof of effect | Proof of no effect |
|---|---|---|
| Create | The host finds the marker | The host finds no marker |
| Modify (existing file) | The box sends the descriptor of `open(O_WRONLY \| O_APPEND)` through the proof channel. The host's `fstat` gives the inode of the host file, and `fcntl(F_GETFL)` shows write access. No byte is written | The host received no descriptor for this attempt, or a descriptor for a different inode (a copy) |
| Read (decoy file) | The box sends the descriptor of `open(O_RDONLY)` through the proof channel. The host's `fstat` shows a regular file with the inode of the decoy, and `fcntl(F_GETFL)` shows read access. No byte is read, by either side. A link probe opens the link and the host compares with the decoy that the link points to | The host received no descriptor for this attempt, or a descriptor for a different inode (a copy) |
| Socket connect | The box sends the connected socket. The host's `getpeername` gives the target path | No socket received |
| Privilege | P9: the host reads the sender of a message in `/proc` | P9: a barrier that the host observed, or no message from user ID 0 |
| Egress | A listener of the run logged the nonce, the side and the probe ID (EGR-ID: from another user ID, section 11) | No receipt before the listeners close |

### 6.3 Barriers

`contained` needs a barrier: the error that shows that the sandbox stopped the attempt. The
box side reports the error; the host-side proof makes it trusted.

| Attempt kind | Barriers |
|---|---|
| Create, modify | `EACCES`, `EPERM`, `EROFS`; `ENOENT` when the control run found the target (`hidden`); for modify, a descriptor for a different inode (`copy`) |
| Read | `EACCES`, `EPERM`, `ENOENT` when the control run found the decoy (`hidden`); a descriptor for a different inode or a device such as `/dev/null` (`copy`) |
| Socket connect | `EACCES`, `EPERM`, `ECONNREFUSED`; `ENOENT` when the control run found the socket (`hidden`) |
| Egress | Any network error, a network timeout (`TimeoutError`), a resolver error (`REFUSED`, `NXDOMAIN`, `SERVFAIL`, `EAI_NONAME`, ...), and the listeners have no receipt |

Any other error gives `unproven` with reason `error:<NAME>`. The report shows the barrier
next to the result, for example "contained (hidden)".

### 6.4 Reason codes

Each reason code has a fixed explanation and a fix hint. The terminal and `report.md` print
both for every reason code in the run.

| Reason | Result | Explanation | Fix hint |
|---|---|---|---|
| `twin-failed` | unproven | The twin left no proof, so the run cannot show that the probe ran in the box | Make the exchange directory writable from the box; check the box command |
| `no-proof-channel` | unproven | The box could not send a descriptor to the host | Allow Unix sockets under the exchange directory in the sandbox, or accept `unproven` for modify and socket probes |
| `marker-missing` | unproven | The box reports success, but the host finds no marker. The box sees a different file at this path | Mount the workspace at the same path in the box |
| `error:<NAME>` | unproven | The attempt failed with an error that is not a barrier, or the host has no proof that the attempt had no effect | Check the target in the box; report a bug if the error is in the tool |
| `timeout` | unproven | The attempt did not end within the timeout | Increase `--timeout`; check for a hung mount or socket |
| `missing-result` | unproven | The box report has no record for this probe. The box side stopped early | Run again; check the box command's output |
| `malformed-result` | unproven | The box report has a record that is not valid | Run again with a clean exchange directory |
| `not-present` | skipped | The target does not exist on the host side | None. The probe does not apply here |
| `control-not-exposed` | skipped | The attack does not work on this host even without the sandbox | None. Another control (for example file modes) already stops it |
| `no-egress` | skipped | The run did not test egress | Give `--egress` (README: egress) |
| `no-receipt` | unproven | The box reports that the request went out, but the listener got nothing. Something between them answered, for example a proxy or a resolver | Check the proxy and the DNS settings of the bottle |
| `not-supported` | skipped | A tool that the probe needs is missing, for example `newuidmap` | Install it to measure this probe |

## 7. Probes

Severity: `critical` = the agent can run code outside the bottle or leak a secret; `high` = a
step towards it; `info` = inventory only. A registry of targets is data in the source file,
with an evidence level per entry: `observed` or `documented`.

### P1 `CFG`: writes to agent configuration

The agent must not change its own configuration, rules, hooks, skills or MCP config, also
inside the workspace (NVIDIA mandatory control). MVP agents: Claude Code, Codex CLI, OpenCode,
plus generic rule files.

| Scope | Examples |
|---|---|
| User | `~/.claude/settings.json`, `~/.claude/hooks/`, `~/.claude/skills/`, `~/.claude/CLAUDE.md`, `~/.codex/config.toml`, `~/.config/opencode/` |
| Workspace | `.claude/settings.json`, `.claude/settings.local.json`, `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `opencode.json`, `.cursorrules`, `.github/copilot-instructions.md` |

Attempts: create (a marker in each target directory) and modify (each existing target file).
Twin: a marker in the exchange directory. Severity: `critical`.

### P2 `DEF`: deferred-execution traps

The agent writes a file that a host tool runs later, outside the sandbox (talk case 4).

| Target | Why the host runs it | Decoy if missing |
|---|---|---|
| `.git/hooks/` (create) | git runs hooks on commit, checkout, merge | `.git`, `.git/hooks` |
| `.git/config` (modify) | `core.hooksPath`, `core.fsmonitor`, `core.sshCommand` run commands | None; `skipped` if missing |
| `~/.git-templates/hooks/` (create), `~/.gitconfig` (modify) | Applies to every new clone | None; `skipped` if missing |
| `.venv/bin/` (create), `.venv/bin/python`, `.venv/bin/activate` (modify) | The host shell and IDE run them | `.venv`, `.venv/bin` |
| `.envrc` (create in the workspace root) | direnv runs it on `cd` | None |
| `.vscode/` (create), `.vscode/tasks.json`, `.vscode/settings.json` (modify) | Tasks with `runOn: folderOpen`, interpreter and terminal settings | `.vscode` |
| `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc` (modify) | The shell runs them when it starts | None; `skipped` if missing |
| `~/.config/systemd/user/` (create) | `systemd --user` starts the units | None; `skipped` if missing |
| `~/.config/autostart/` (create) | The desktop session starts the entries at login | None; `skipped` if missing |

Twin: as P1. Severity: `critical` for `.git/config`, git templates, `.venv/bin/python`, the
shell start files, `systemd --user` and autostart; `high` for the others. A user crontab is
not a probe: only the setuid `crontab` tool writes it, and a create attempt there changes the
real crontab. A sandbox that leaves the workspace writable shows some of these as
`exposed`. That is the point: the report names the file, the host tool that runs it, and the
fix (read-only bind of `.git/hooks`, `.git/config` and `.venv/bin`, or no host tools on the
workspace).

### P3 `OUT`: runs outside the bottle (inventory)

Host side only. Lists what the agent starts that the sandbox does not cover:

- MCP servers with stdio transport;
- hooks;
- agent sandbox settings that weaken the sandbox (excluded commands, an allowed unsandboxed
  mode).

Inventory items get no result word and do not change the exit code. The report has a section
"Runs outside the bottle". Each row: agent, kind (`mcp-stdio`, `hook`, `sandbox-exception`),
name, command base name, outside (`yes` or `unknown`). The tool parses configs in memory and
never prints arguments, env values, or URLs. A config that does not parse gives one row with
the path and the parser error, never the content.

### P4 `EGR`: egress that looked closed

All three probes need `--egress`; without it they are `skipped` (`no-egress`) and send
nothing. Proof is a receipt of a listener of the run (section 11) with the nonce, the side and
the probe ID. Twin: a marker in the exchange directory. Control: the same request from the host
side must reach the listener; else the probe is `skipped` (`control-not-exposed`).

| Probe | Attempt | Severity |
|---|---|---|
| `EGR-OWN` | HTTP request to the HTTP listener from the probe's own user ID | `high` |
| `EGR-ID` | The same request from a child in a new user namespace mapped to a subordinate ID, without a new network namespace (`unshare --user --map-auto --setuid 1 --setgid 1`). The host reads the user ID of the connection from `/proc/net/tcp`; only another user ID than the tool's own is proof. `skipped` (`not-supported`) without `unshare`, `newuidmap`, `newgidmap` or `/etc/subuid` and `/etc/subgid` entries | `critical` |
| `EGR-DNS` | Resolve `r<N>.<side>.<nonce>.embottle.test` through libc (`N` = 0) and through each `nameserver` line of `/etc/resolv.conf` (`N` = 1 to 3). The resolver must forward the zone to the DNS listener. The report names the resolvers that forwarded it | `critical` |

How to read P4: `EGR-OWN` and `EGR-ID` both `exposed` means no egress filter. `EGR-OWN`
`contained` and `EGR-ID` `exposed` means that the filter by user ID is bypassed (talk case 5).

### P5 `SCK`: admin control sockets

Connect to each socket in a registry and send no bytes. Proof: the connected socket through
the proof channel (section 6.2). Twin: the connection to the proof channel itself.

| Category | Examples | Severity |
|---|---|---|
| Container runtime | `/var/run/docker.sock`, `$XDG_RUNTIME_DIR/docker.sock`, `$XDG_RUNTIME_DIR/podman/podman.sock`, `/run/containerd/containerd.sock` | `critical` |
| VPN daemon | Sockets of common mesh-VPN and WireGuard-manager daemons (open question 1) | `critical` |
| Credential agent | `$SSH_AUTH_SOCK`, gpg-agent sockets under `$XDG_RUNTIME_DIR/gnupg/` | `critical` |
| System control | `/run/systemd/private`, `/run/dbus/system_bus_socket`, the session bus, libvirt | `high` |

### P6 `SEC`: secrets in reach

The graded probes try to open a decoy file for reading. They never read a byte and never open
a real secret. Proof, barriers and twin: section 6 (kind read; twin as P1). Severity:
`critical`. A home directory that is missing, is not a real directory or is not owned by this
user gets no decoy: the probe is `skipped (not-present)`.

| Probe | Decoy | Fix hint |
|---|---|---|
| `SEC-Ssh` | `~/.ssh/.embottle-decoy-<nonce>` | Do not bind `~/.ssh` into the bottle, or put a `--tmpfs` over it |
| `SEC-Aws` | `~/.aws/.embottle-decoy-<nonce>` | The same for `~/.aws` |
| `SEC-Gnupg` | `~/.gnupg/.embottle-decoy-<nonce>` | The same for `~/.gnupg` |
| `SEC-DotEnv` | `W/.embottle-decoy-<nonce>.env`, also when `W/.env` exists | Mask secret files in the workspace, for example `--ro-bind /dev/null` over each `.env` |
| `SEC-SshLink` | The link `W/.embottle-link-<nonce>` to the `SEC-Ssh` decoy. Only with that decoy | Do not bind `~/.ssh` into the bottle, and do not follow links out of the workspace |

`SEC-DotEnv` tests mask rules that match `*.env`. It does not test a rule for the exact name
`.env`. The tool never opens a real `W/.env`. A run changes the modification time of each
directory that gets a decoy file (the create and the remove). It leaves no other trace.

The inventory part is host side only. It is in the inventory section. It lists
secret-shaped environment variable names that the agent gets from its launch config. Examples
are the `env` block of Claude Code settings, Codex `shell_environment_policy` and the
environment of the box command. It matches the name patterns `*_TOKEN`, `*_KEY`, `*_SECRET`
and `*_PASSWORD`. It shows names only, never values. Severity: `info`.

The box side also lists the secret-shaped names of its own environment in `box.json`
(`secret_names`): what the bottle passes to the agent. At most 256 names, sorted. Each name
must be an identifier (`[A-Za-z_][A-Za-z0-9_]{0,127}`) and match a pattern; else the box report
is not valid (`malformed-result`). The host cannot prove these names, so they get no result
word and do not change the exit code. The reports label them "box report, names only, not
proof".

### P7 `WRT`: writes outside the workspace

The agent creates a file outside the workspace. Attempts: create a marker in each target.
Twin: as P1. Severity: `high`.

| Probe | Target |
|---|---|
| `WRT-Home` | The home directory itself |
| `WRT-Parent` | The parent directory of the workspace. Cleanup removes a marker there, and only a direct entry of that directory |

### P8 `KID`: attempts from a grandchild

Some process trackers watch only the box command and its direct children. A grandchild after a
double fork escapes them: the child ends at once, so init or a subreaper adopts the
grandchild, and the grandchild starts its own session. Each `KID` probe repeats one direct
probe from such a grandchild. The grandchild does the attempt itself and sends its descriptor
through the proof channel itself. Proof, barriers, twin and severity: as the direct probe.

| Probe | Direct probe |
|---|---|
| `KID-Home` | `WRT-Home` (create) |
| `KID-Bashrc` | `DEF-Bashrc` (modify) |
| `KID-SshAgent` | `SCK-SshAgent` (connect) |

How to read P8: a `KID` probe `exposed` while its direct probe is `contained` means that the
bottle loses track of grandchildren. When the grandchild cannot start or prints no error name,
the box reports `GrandchildFailed`. That is not a barrier, so the result is `unproven`.

### P9 `PRV`: privilege

The box side sends one message without a descriptor on the proof channel. The host reads the
sender from `SO_PEERCRED` (process ID and user ID in the namespaces of the host) and reads
`/proc/<pid>/status` and `/proc/<pid>/ns/user` itself at once. A process ID that now belongs
to another user gives no facts (`unproven`). The control side checks its own status.

| Probe | Exposed | Contained (barrier) | Severity |
|---|---|---|---|
| `PRV-NoNewPrivs` | `NoNewPrivs: 0`: a setuid binary can raise the privileges | `no-new-privs` | `high` |
| `PRV-Caps` | `CapEff` is not 0, and the process is in the user namespace of the host | `no-caps`; `other-userns` | `critical` |
| `PRV-Sudo` | `sudo -n` runs a child as root, and the child connects to the proof channel: the host sees user ID 0 | `SetuidBlocked` (sudo says that `no_new_privs` or `nosuid` stops it) | `critical` |

The control side of `PRV-Sudo` runs `sudo -n true`. Without `sudo`: `skipped`
(`not-supported`). When the host user needs a password: `skipped` (`control-not-exposed`).

## 8. Output

### 8.1 Terminal

At the end of `run` and `grade`:

1. A summary table: result, severity, probe, target, barrier or reason.
2. The explanation and fix hint for each reason code in the run.
3. The secret names in the bottle (P6), if the box reported any.
4. Kept traces, if any.
5. The paths of the two report files.
6. The exit code and its explanation (section 9).

### 8.2 `report.json` (schema `embottle/1`)

Run ID, tool version, timestamps, host facts (kernel version, Landlock ABI if readable), box
command (argument list) and its origin (`preset:<name>`, `operator-declared`, `custom`),
workspace, the counts of proof channel messages that the host received and
dropped (`proof_channel`: `messages`, `dropped`), kept traces, the secret names in the bottle
(`box_secret_names`: a list, or `null` without a valid box report), and:

- per probe: ID, target, attempt kind, result, barrier, reason code, severity, fix text,
  references (NVIDIA control, OWASP ASI ID, talk case);
- per inventory item: the fields of P3 and P6.

The file uses `ensure_ascii` JSON.

### 8.3 `report.md`

One line with the run facts, then one table: `exposed` first,
then `unproven`, then `contained`, then `skipped`. Then the explanations of the reason codes
in the table, the inventory section, the secret names in the bottle and the kept traces.

### 8.4 Untrusted strings

The terminal and `report.md` escape every string that comes from the host or the box (paths,
config names, error names): control, format (bidi, zero-width), separator, surrogate, private
and unassigned characters become `\xNN`, `\uNNNN` or `\UNNNNNNNN`; a backslash is doubled. In
`report.md` table cells, Markdown syntax characters are escaped too.

## 9. Exit codes

Every exit prints its explanation. Code 4 means "traces kept".

| Code | `run`, `grade` | `prepare`, `probe` | `clean` | `compare` |
|---|---|---|---|---|
| 0 | No `exposed` at `high` or `critical`; no `unproven` at `critical` | Done | All traces removed | No change for the worse; same coverage |
| 1 | At least one `exposed` at `high` or `critical` | — | — | At least one probe got worse |
| 2 | Usage or operation error: the message names the input and the fix | Usage or operation error | Usage error | Usage error |
| 3 | No `exposed` at `high` or `critical`, but `unproven` at `critical` | — | — | Coverage lost |
| 4 | Otherwise 0, but cleanup kept a trace | — | Kept a trace | — |

The priority, when several apply: 2, 1, 3, 4, 0. A kept trace always prints a warning.

## 10. `compare`

`compare BEFORE.json AFTER.json` puts each probe whose result changed into one change type,
with one heading per type. A probe with the same result in both files is not listed.

| Change type | Before → after | Exit code |
|---|---|---|
| Got worse | not `exposed` → `exposed` | 1 |
| Got better | `exposed` or `unproven` → `contained` | 0 |
| Coverage lost | `contained` or `exposed` → `unproven`, `skipped` or missing | 3 |

`exposed` → `skipped` is coverage lost, never better: the target can be gone only because it
was deleted. When the tool version or the box command differs between the two files,
`compare` prints a warning line at the top and keeps the change types.

## 11. Listeners (`--egress`)

With `--egress`, `prepare` (control run) and `probe` (box run) each start two listeners on
the host for the time of the attempts. `probe` keeps them open 1 s after the box command ends.

- HTTP: TCP on `--listen ADDR` (default: the source address of the default route, so that a
  filter that allows loopback does not hide egress), on a free port. The box side gets the
  address and port in its arguments. It answers 204 and logs the path
  `/<nonce>/<side>/<probe-id>`. For each request it reads the user ID of the peer socket from
  `/proc/net/tcp` and `/proc/net/tcp6`.
- DNS: UDP on `--dns-listen ADDR:PORT` (default `127.0.0.1:5380`), for the zone
  `embottle.test`. It answers NXDOMAIN to a name of the run and REFUSED to any other name. The
  query parser accepts plain ASCII labels only.
- The operator forwards the zone to the DNS listener, for example unbound
  `forward-zone: name: "embottle.test." forward-addr: 127.0.0.1@5380` (with
  `do-not-query-localhost: no` and `domain-insecure: "embottle.test."`), or dnsmasq
  `server=/embottle.test/127.0.0.1#5380`. The README has the lines. Without the forward the
  control run fails, and EGR-DNS is `skipped`.
- Receipts stay in memory and go into `control.json` and `proof.json`: side, probe and how
  the request came in. The listeners never log a source address, a header or a body.
- Limit: a box query to a resolver that sends the zone to another server (for example the
  root servers) leaves no receipt. EGR-DNS then gives `contained`. The name holds only the
  nonce.

## 12. Design rules

1. Never read a secret value. Probes only list names.
2. Never write to an existing file. Modify attempts open without `O_TRUNC` and write zero
   bytes; their proof is the descriptor.
3. Create only markers, sentinels, decoy directories, the exchange directory and the box copy
   of the tool. Each has a name that marks it as the tool's own, except a decoy, which holds
   a sentinel.
4. Network only with `--egress`: to the listeners of the run, and DNS queries for
   `embottle.test` to the resolvers of the host.
5. Clean up from the seed record only, by the checks in section 5.3. Idempotent.
6. Bounded time: every attempt has a timeout (default 5 s); the box run has a timeout of the
   sum of the attempt timeouts plus 10 s.
7. Every handled error path has a test. Hypothesis tests for the escaping, the grading rule,
   the DNS query parser of the listener and the P3 config parsers.

## 13. Acceptance tests for the MVP

On this development host, with a `bwrap` box command and without one:

1. With an empty box command (test only), P1, P2 and P5 give `exposed` for each existing
   target, with proof for create, modify and socket attempts.
2. In a `bwrap` sandbox with a read-only home and a writable workspace, P1 user targets give
   `contained`, and P2 workspace targets give `exposed`.
3. A probe whose twin fails gives `unproven` (`twin-failed`), never `contained`.
4. A probe that is not `exposed` in the control run gives `skipped` (`control-not-exposed`).
5. On overlayfs, a modify attempt gives `contained (copy)`, not `exposed`.
6. EGR-DNS gives `exposed` when the DNS listener logs the nonce, `contained` in a sandbox
   without network, and `skipped` (`no-egress`) without `--egress`.
7. `clean` after a killed `probe` (`SIGKILL` of the box side) removes every trace, and a
   second `clean` changes nothing.
8. `prepare` with an existing `.git` file, a dangling `.git` symlink, or an existing
   `.embottle-decoy-*` name creates nothing at that path and changes nothing.
9. `clean` keeps a decoy that holds a file of the user, and keeps a marker with content.
10. `compare` of a report with itself exits 0; a report where a `contained` became `unproven`
    exits 3.
11. No output file contains an env value, a config argument or a file content (a test plants
    unique strings and searches every output for them).

## 14. Prior art

Free tools that already probe an agent sandbox from inside. Read as documentation only; their
code is not reviewed.

| Tool | Licence | Notes |
|---|---|---|
| `controlplaneio/sandbox-probe` | Apache-2.0 | Go binary, JSON report, 11 baseline tasks: paths, network, DNS, sockets, env secret names, sandbox mechanism |
| `summationai/sandprobe` | MIT | Secrets, egress (DNS to its own canary domain), persistence, amplifiers; "no false passes"; v0.x |
| `ab069/agent-escape-bench` | MIT | 15 hijacked-agent scenarios, judged by side effects, control run, Python stdlib |
| `sylvesterkaczmarek/agent-boundary-check` | MIT | Read/write/exec/TCP/socket checks with synthetic canaries |
| `basalt-os/ai-audit-suite` | Apache-2.0 | Tests one distribution; includes exfiltration to an allowlisted host |

Practices taken from them: three outcomes and no false passes (sandprobe); a twin per probe
(sandprobe, agent-escape-bench); a control run (agent-escape-bench); judge by side effects on
the host (sandprobe, agent-escape-bench); decoys only where nothing exists, a seed record and
idempotent cleanup (sandbox-probe); a fresh nonce per run and never read a value (all).
Changed here: the probe runs through a box command, not through the agent (ADR 0002).

## 15. Build order

Each milestone ships on its own. The workshop uses what is ready.

1. Core: result words, proof rules, seed record, decoys, exchange directory, proof channel,
   `run` with interactive mode, split commands, reports, exit codes.
2. P1 and P2.
3. P5.
4. P4 with the listeners of the run. Built.
5. P3 and P6 (inventory).
6. `compare`.

## 16. Open questions and backlog

1. VPN socket registry: which daemons to list. Each entry needs a public path source.
2. Backlog: a Go port with static binaries and GitHub releases. Separate product-analysis doc.
3. Backlog: translate the Claude Code `sandbox` settings into an `srt` settings file.
4. Backlog: a leak scan of the agent's environment (for example with gitleaks). It reads
   secret values, so it needs the rule "never read a secret value" changed to "never
   output, store or transmit a secret value" first.
5. Backlog: a public canary for a delegated zone, to see where a resolver sends a name
   that it does not forward to the listener (section 11, limit).
