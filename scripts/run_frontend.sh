#!/usr/bin/env bash
# Start the React dashboard dev server (proxied to the backend on 127.0.0.1:8000)
set -euo pipefail
cd "$(dirname "$0")/../frontend"
[ -d node_modules ] || npm install
exec npm run dev
