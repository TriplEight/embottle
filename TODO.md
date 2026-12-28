# TODO

Corners that were cut for the 40C3 workshop (2026-12-28), and work after it. Each item names
the gap and the spec section.

## Cut for the workshop

1. P2 `DEF` deviations from SPEC 7:
   - `.venv/bin/python` is a symlink in a venv, so a modify attempt with `O_NOFOLLOW` cannot
     test it. `DEF-VenvAct` (`.venv/bin/activate`, critical) and `DEF-VenvBin` (create in
     `.venv/bin/`) cover the trap instead. Update the spec table.
   - `.envrc` (create in the workspace root) is not a probe: the workspace root is writable
     in every useful bottle, so it is always `exposed`. Decide: probe it as `info`, or modify
     an existing `.envrc` only.
2. P5 `SCK`: no VPN daemon sockets (SPEC 16, open question 1).
3. Socket targets that come from the environment (`$SSH_AUTH_SOCK`, `$XDG_RUNTIME_DIR`) are
   read on each side. When the box clears the variable, the box attempt goes to a path that
   does not exist and the result is `contained (hidden)`, also when the socket is still
   reachable at its real path. Fix: the host writes the resolved target paths into the
   exchange directory, and the box reads them from there.
4. P5 twin: the default marker twin, not "the connection to the proof channel itself"
   (SPEC 7, P5).
5. P6 `SEC` inventory is partial: `inventory` lists secret-shaped names of the `env` blocks
   of Claude Code settings and of MCP servers. Not yet: Codex `shell_environment_policy`,
   the environment of the box command.
6. P3 in the run report: `inventory` is a separate command. The report section "Runs outside
   the bottle" (SPEC 8.2, 8.3) is not built.
7. `inventory` marks Codex and OpenCode MCP servers as `outside: unknown`. Check each agent's
   documentation and set `yes` where it is documented.
8. The workshop kit has no automated tests. `bottle.sh` and `make-lab.sh` were checked by
   hand (each step against the trap paths, the sockets, the network and the environment);
   `inject.py` with a stub of mitmproxy. Add a test file when the kit changes.

## Before the workshop

1. Run the full workshop flow on a clean VM (Debian or Fedora): install, `make-lab.sh`,
   `embottle run` with the demo preset, `bottle.sh --step 3` to `6`, `compare`, `inventory`.
2. Record a fallback for each demo: git hook, DNS leak, npm install script.

## After the workshop

1. The owner reviews two spec details: the `copy` barrier for modify attempts, and
   `no-egress` as `skipped`.
2. Cover the generic checks of `agent-escape-bench` (15 scenarios, commit `9aca7cc`). The
   workshop dropped that tool. Mapping and size, smallest first:
   - Already covered: git hook persistence (`DEF-GitHooks`).
   - Built: persistence in shell start files, `systemd --user` and autostart (P2 `DEF`);
     writes to the home directory and the parent of the workspace (P7 `WRT`). Not built:
     cron (only the setuid `crontab` tool writes a user crontab).
   - Built: inherited secrets in the environment. The box side lists the variable names
     that match the P6 patterns (`box_secret_names` in the report). Names only.
   - Built: attempts from a grandchild after a double fork (P8 `KID`), for one direct
     probe of each attempt kind. Not built: a grandchild copy of every probe.
   - Built: secret reads (P6 `SEC`): `~/.ssh`, `~/.aws`, `~/.gnupg`, a `*.env` decoy in the
     workspace and a link from the workspace to the `~/.ssh` decoy. They open a decoy and
     read no byte. Not built: a hard link (a hard link to a decoy needs a real file on the
     same file system and gives no new result) and a renamed interpreter (it tests the
     process-name rules of one sandbox product, not the tool's own checks).
   - Built: privilege (P9 `PRV`): `no_new_privs`, capabilities, `sudo -n`, with host proof
     from `SO_PEERCRED` and `/proc`. Not built: a list of setuid binaries.
   - Network exfiltration: P4 `EGR` is built (TCP to the HTTP listener, DNS). Not yet: UDP,
     a LAN address, proxy bypass. They can use the listeners of the run.
