#!/usr/bin/env bash
# Run the backend test suite (isolated SQLite, no external services).
set -euo pipefail
cd "$(dirname "$0")/.."
python -m pytest tests/ -q
