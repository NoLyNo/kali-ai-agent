# Run the backend test suite (isolated SQLite, no external services).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
python -m pytest tests/ -q
