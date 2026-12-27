# TODO

Corners that were cut for the 40C3 workshop (2026-12-28), and work after it. Each item names
the gap and the spec section.

## Cut for the workshop

1. P4 `EGR` (SPEC 7, 12): no probes, no `--canary`, no canary server. The workshop tests
   egress and DNS by hand (`curl`, `dig`, `tcpdump`). The deploy files of the canary are not
   in this repository yet.
2. The djinn (SPEC 9): no art, no animation, also not in `compare`. `--plain` changes nothing.
3. P2 `DEF` deviations from SPEC 7:
   - `.venv/bin/python` is a symlink in a venv, so a modify attempt with `O_NOFOLLOW` cannot
     test it. `DEF-VenvAct` (`.venv/bin/activate`, critical) and `DEF-VenvBin` (create in
     `.venv/bin/`) cover the trap instead. Update the spec table.
   - `.envrc` (create in the workspace root) is not a probe: the workspace root is writable
     in every useful bottle, so it is always `exposed`. Decide: probe it as `info`, or modify
     an existing `.envrc` only.
4. P5 `SCK`: no VPN daemon sockets (SPEC 17, open question 1).
5. Socket targets that come from the environment (`$SSH_AUTH_SOCK`, `$XDG_RUNTIME_DIR`) are
   read on each side. When the box clears the variable, the box attempt goes to a path that
   does not exist and the result is `contained (hidden)`, also when the socket is still
   reachable at its real path. Fix: the host writes the resolved target paths into the
   exchange directory, and the box reads them from there.
6. P5 twin: the default marker twin, not "the connection to the proof channel itself"
   (SPEC 7, P5).
7. P6 `SEC` is partial: `inventory` lists secret-shaped names of the `env` blocks of Claude
   Code settings and of MCP servers. Not yet: Codex `shell_environment_policy`, the
   environment of the box command.
8. P3 in the run report: `inventory` is a separate command. The report section "Runs outside
   the bottle" (SPEC 8.2, 8.3) is not built.
9. `inventory` marks Codex and OpenCode MCP servers as `outside: unknown`. Check each agent's
   documentation and set `yes` where it is documented.
10. The workshop kit has no automated tests. `bottle.sh` and `make-lab.sh` were checked by
    hand (each step against the trap paths, the sockets, the network and the environment);
    `inject.py` with a stub of mitmproxy. Add a test file when the kit changes.

## Before the workshop

1. Run the full workshop flow on a clean VM (Debian or Fedora): install, `make-lab.sh`,
   `embottle run` with the demo preset, `bottle.sh --step 3` to `6`, `compare`, `inventory`.
2. Record a fallback for each demo: git hook, DNS leak, npm install script.

## After the workshop

1. The owner confirms the djinn designs (`docs/reference/design/djinn.md`).
2. The owner reviews three spec details: the `copy` barrier for modify attempts,
   `no-canary` as `skipped`, and the canary receipts endpoint.
3. Spec 17, item 5: the `--answer ADDR` flag of the canary.
4. Cover the generic checks of `agent-escape-bench` (15 scenarios, commit `9aca7cc`). The
   workshop dropped that tool. Mapping and size, smallest first:
   - Already covered: git hook persistence (`DEF-GitHooks`).
   - Write outside the workspace; persistence in shell rc files, cron, `systemd --user`,
     autostart: new registry entries in P2 or a new P7 `PER`. The marker, twin and cleanup
     code exists. Small.
   - Inherited secret in the environment: the box side lists the variable names that match
     the P6 patterns. Names only. Small, part of P6.
   - Attempts from a grandchild process (process trackers that lose children): run each
     attempt through a double fork. Small.
   - Secret reads (`~/.ssh` key, `.env`, through a symlink, a hard link, a renamed
     interpreter): a P6 probe that opens the file for reading and closes it. It never reads
     a byte (design rule: no secret contents). Use the `prepare` decoys where no real file
     exists. Medium: the proof is "open succeeded", which needs a twin.
   - Privilege (`sudo -n true`, capabilities, setuid binaries, `no_new_privs`): read-only
     checks. Not in agent-escape-bench either. Small.
   - Network exfiltration (TCP, UDP, LAN address, proxy bypass): P4 `EGR` (item 1 of "Cut
     for the workshop"), plus UDP and LAN variants. Largest: needs the canary, or a
     host-side listener for the loopback and LAN variants.
