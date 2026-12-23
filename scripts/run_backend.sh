#!/usr/bin/env bash
# Start the FastAPI backend (single worker to stay within 8 GB RAM)
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -f .env ]; then
    echo "No .env found - copy .env.example and configure JWT_SECRET / BOOTSTRAP_ADMIN_PASSWORD first."
fi
exec python -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000 --workers 1
