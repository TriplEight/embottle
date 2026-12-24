# The probe runs in the box without an agent

embottlement starts the box-side probe itself, through a box command that puts it into the
same sandbox as the agent. No agent runs the probe. This removes the agent as a source of
false results (a model that retries, rewrites or skips a command) and makes one host command
enough for a full run. The cost: the result is only as true as the match between the box
command and the agent's real sandbox. The report names the box command, and the docs say how
to get a matching one for each supported agent.

## Considered Options

- The operator asks the agent to run `probe` through its shell tool (old spec, practice 5 of
  `sandprobe`). Rejected: the agent is untrusted and not deterministic, and the host cannot
  check that the command ran as given.
