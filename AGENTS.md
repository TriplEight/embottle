# AGENTS.md — embottle

Project guidance for coding agents is in [`CLAUDE.md`](CLAUDE.md). Read it first.

- Spec: `SPEC.md`. Terms: `CONTEXT.md`. Decisions: `docs/reference/adr/`.
- Check and test: `make check` and `make test`.
- Rules: no host names or secrets in any file, the tool never reads a secret value, and
  every result claim needs host-side proof.
