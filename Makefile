.PHONY: help check test build

help:   ## list the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-8s %s\n",$$1,$$2}'

check:  ## ruff check, ruff format --check, mypy
	@uv run --frozen ruff check
	@uv run --frozen ruff format --check
	@uv run --frozen mypy

test:   ## the full pytest suite
	@uv run --frozen pytest

build:  ## no build step
	@echo "No build step: embottle.py is the artefact."
