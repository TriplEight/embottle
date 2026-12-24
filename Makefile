# Stack profile — the ONE place this project's build/test/run commands live.
# Humans, agents, hooks, and CI all call these targets; never hard-code raw commands
# elsewhere. See METHODOLOGY.md §1 and CLAUDE.md "Stack profile".
#
# `check` ships working — harness sanity (script syntax, docs-index freshness, action-pin
# structure, fast self-test) — and is what the Stop hook runs, so keep it fast. Extend it with
# your stack's type-check + lint. `test` ships with shellcheck over the harness scripts and
# REQUIRES it: a lint that skips when the tool is absent is green for the wrong reason.
# The remaining recipes no-op with a reminder until filled in for your stack (TS/Node
# examples shown commented), so a fresh scaffold doesn't block work.

# BEGIN SHARED SHELL GATE
.PHONY: check test test-suite lint test-one build run help

help:           ## list available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-10s %s\n",$$1,$$2}'

check:          ## fast sanity gate: harness checks + your type-check/lint. Run by the Stop hook.
	@for f in scripts/*.sh scripts/hooks/*.sh scripts/lib/*.sh; do bash -n "$$f" || exit 1; done
	@scripts/docs-index.sh --check
	@scripts/check-payload-manifest.sh
	@scripts/check-action-pins.sh
	@scripts/self-test.sh --fast
	@uv run --frozen ruff check
	@uv run --frozen ruff format --check
	@uv run --frozen mypy
test: test-suite lint  ## full test suite, then shell lint
	@scripts/self-test.sh --full
	@command -v shellcheck >/dev/null 2>&1 || { echo "shellcheck is required for make test." >&2; exit 1; }
	@shellcheck scripts/*.sh scripts/hooks/*.sh scripts/lib/*.sh
	@uv run --frozen pytest
test-suite:     ## full test suite without the shell lint
	@scripts/self-test.sh --full

lint:           ## ShellCheck on every inventoried shell file
	@command -v shellcheck >/dev/null 2>&1 || { echo "shellcheck is required for 'make lint' — install it (brew install shellcheck / apt-get install shellcheck)." >&2; exit 1; }
	@scripts/shell-inventory.sh --lint
# END SHARED SHELL GATE
#	npm run test:run

test-one:       ## one harness group: F=controller|stations supports S=tag[,tag]
	@uv run --frozen pytest "$(F)"
build:          ## production build
	@echo "No build step: embottlement.py is the artefact."
run:            ## start the app locally (for /run and /verify)
	@scripts/doctor.sh
RED_FIRST_SIGNATURE := ^FAILED .* - (assert |AssertionError)
.PHONY: verify-prepare
verify-prepare:
	@if [ -f requirements.txt ]; then python3 -m pip install --cache-dir "$(shell git rev-parse --path-format=absolute --git-common-dir)/agentic-flow/cache/pip" --require-hashes -r requirements.txt; fi
