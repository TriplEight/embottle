# CLAUDE.md — embottle

## What this project is

`embottle` measures, from inside an AI agent sandbox, which ways out work. It proves each
answer on the host side. Spec: `SPEC.md`. Terms: `CONTEXT.md`. Decisions:
`docs/reference/adr/`. Design drafts: `docs/reference/design/`. The history of the
core build is in `docs/done/feature-core.md`.

- One file, `embottle.py`: Python 3.11 or newer, standard library only, Linux only.
- `workshop/` is the 40C3 workshop kit (`README.md` there). It is not part of the tool:
  `inject.py` is a mitmproxy addon and imports mitmproxy. Shell files pass `shellcheck`.
- Dev tools (ruff, mypy, pytest, Hypothesis) come from `uv`. Run `uv sync --frozen` once.
- Licence: AGPL-3.0-or-later. Every source file starts with
  `# SPDX-License-Identifier: AGPL-3.0-or-later`. Ruff rule `CPY001` checks it.

## Rules

1. This repository is public. No host names, tailnet names, providers, internal paths,
   transaction IDs or key material in any file. Describe incidents in generic words.
2. The tool never reads a secret value and never writes to an existing file. It sends data
   only to the listeners of the run, with `--egress` (`SPEC.md` sections 12 and 13).
3. Every result claim needs host-side proof (ADR 0001). A statement in `box.json` is
   never proof.
4. Write prose in ASD-STE100 style: active voice, short sentences, one idea per sentence.
5. Add no dependency without a reason. The tool itself has none.
6. Commits use the owner's Git identity only. No agent attribution: no agent author or
   committer, no `Co-Authored-By` or "Generated with" lines, no agent signing keys.

## Check and test

| Command | What it does |
|---|---|
| `make check` | `ruff check`, `ruff format --check`, `mypy` |
| `make test` | the full pytest suite (warnings are errors) |
| `prek run --all-files` | the Git hooks: file hygiene, gitleaks, ruff, mypy |

Run `make check` and `make test` before every commit. Fix every warning. Add an inline
ignore only with a reason in the comment.

## Code and test rules

- A function has at most 100 lines, complexity 8 and 5 positional parameters. A line has at
  most 100 characters. Imports are absolute. Public functions have Google-style docstrings.
- No commented-out code. A comment says why, not what.
- A handled error has a message with the operation, the input and the fix. A test triggers
  every handled error path.
- Tests check behavior. Mock only at the boundary. Parsers and escaping have Hypothesis
  tests.
- The cleanup rules are the destructive surface (`SPEC.md` 5.3). Change them only with a
  test that shows the new check.

## Gotchas

- `grade` writes `embottle-<run-id>.json` and `.md` into the current directory. Tests
  change into a temporary directory first (`make_run` in `tests/conftest.py`).
- The box side runs the copy of `embottle.py`, and that copy has no probes. Tests reach it
  in two ways. `fork_launcher` in `tests/conftest.py` runs `box_main` in a forked child.
  `tests/box_probes.py` is an entry point for a real box command.
- Tests that use `chmod 000` assume that the suite does not run as root.
- Commit one logical change at a time. The subject is in the imperative mood and has at
  most 72 characters. The body says why. Stage files by name.
