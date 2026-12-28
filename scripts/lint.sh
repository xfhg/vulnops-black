#!/usr/bin/env bash
# Lint and type-check the harness Python code; rules live in pyproject.toml.
# Used by the pre-commit hook (.githooks/pre-commit) and by CI.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in ruff pyrefly; do
    command -v "$tool" >/dev/null || { echo "lint: $tool is not installed (pip install ruff pyrefly)" >&2; exit 127; }
done
ruff check .
pyrefly check
