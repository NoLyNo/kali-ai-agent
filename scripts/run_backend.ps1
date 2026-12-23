# Start the FastAPI backend (single worker to stay within 8 GB RAM)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path ".env")) {
    Write-Host "No .env found - copy .env.example and configure JWT_SECRET / BOOTSTRAP_ADMIN_PASSWORD first." -ForegroundColor Yellow
}
python -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000 --workers 1
