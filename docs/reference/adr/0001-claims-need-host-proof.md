# Every result claim needs host-side proof

embottlement reports no false positives and no false passes. A probe is `exposed` only when
the host side observes the effect of the attempt itself. A probe is `contained` only when the
host side observes that the attempt had no effect, the twin had an effect, and the control
run was `exposed`. A statement from the box side alone never gives either result; the result
is then `unproven` with a reason code. We accept that some attacks (for example a write to an
existing file that the tool must not change) need a dedicated proof method, or stay
`unproven`, rather than trust the box side.

## Considered Options

- Self-reported `open` for modify attempts (old spec). Rejected: on overlayfs an
  `O_WRONLY` open succeeds on a copy, so the report would show a hole that does not exist.
- Separate evidence classes (`host-verified`, `self-reported`) next to one result. Rejected:
  readers act on the result word and ignore the evidence column.
