# Start the React dashboard dev server (proxied to the backend on 127.0.0.1:8000)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\frontend")
if (-not (Test-Path "node_modules")) { npm install }
npm run dev
