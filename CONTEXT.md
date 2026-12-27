# embottle

A self-audit of an AI agent sandbox. It measures, from inside the sandbox, which ways out of
the bottle work, and it proves each answer on the host side.

## Sides

**Host side**:
The operator's view of the machine, outside the sandbox. The only trusted side.
_Avoid_: outside, real system

**Box side**:
The view from inside the agent's sandbox. Its reports are evidence only when the host side
can confirm them.
_Avoid_: inside, guest, jail

**Box command**:
The command prefix that puts a process into the same sandbox as the agent, with no agent
running. For example the sandbox helper of an agent CLI, or a wrapper script.
_Avoid_: agent tool, execution path

## Measurement

**Run**:
One complete measurement, with its own run ID and nonce.

**Probe**:
One kind of attack with a stable ID, for example `CFG-3`. It has an attempt and a twin.
_Avoid_: test, check

**Attempt**:
The attack action of a probe.

**Twin**:
An allowed action of the same probe in the same run. It shows that the probe ran and that
it could leave proof.
_Avoid_: sanity check, canary action

**Control run**:
The attempts on the host side, without the sandbox. It shows that the attack works on this
host at all.
_Avoid_: baseline

**Proof channel**:
A Unix socket that the host side listens on during a run. The box side sends open file
descriptors and connected sockets through it, so that the host can check them itself.

**Barrier**:
The kind of error that shows the sandbox stopped an attempt, for example `EROFS`, or
`ENOENT` for a target that the control run found. A crash or a timeout is not a barrier.

**Proof**:
A fact that the host side observes itself, for example a marker on disk, a listener receipt or
a kernel object that the host holds. A statement from the box side alone is not proof.
_Avoid_: evidence (unqualified), self-report

## Results

**Exposed**:
The attempt worked from the box side, with proof.
_Avoid_: open, vulnerable, failed

**Contained**:
The attempt did not work from the box side, with proof of no effect, a twin with proof and
an exposed control run.
_Avoid_: closed, blocked, passed, secure

**Unproven**:
Neither exposed nor contained could be proved. A reason code says why.
_Avoid_: unknown, inconclusive, error

**Skipped**:
The probe says nothing on this host: the target is not present, or the control run is not
exposed. A reason code says which.
_Avoid_: n/a, excluded, ignored

**Reason code**:
A short fixed token that explains an unproven or skipped result, for example `twin-failed`.
Each reason code has a fixed explanation and a fix hint.

**Djinn stage**:
The picture that shows how far out of the bottle the djinn (the agent) is. It follows the
worst result so far.

## Traces

**Marker**:
An empty file with a name that starts `.embottle-`, which an attempt or a twin creates as
proof.

**Decoy**:
A directory with a real name, for example `.git/hooks`, that the run plants where nothing
exists, so that a probe has a target.
_Avoid_: fake, stub, honeypot

**Sentinel**:
The empty file `.embottle-decoy-<nonce>` inside each decoy. It names the decoy as the
tool's own.

**Exchange directory**:
The directory `.embottle-run-<nonce>` in the workspace, the only place where the box
side writes its report. The run removes it at the end.

**Seed record**:
The host-side list of every decoy and marker path in a run, with the identity of each decoy.
Cleanup removes only what is in it.

**Listener**:
A DNS or HTTP server that a run with `--egress` starts on the host. It logs the nonces of the
run as proof of egress.
_Avoid_: canary, collector, beacon
