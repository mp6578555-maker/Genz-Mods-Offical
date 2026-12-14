#!/usr/bin/env bash
# Start NDX PANEL on this machine only (127.0.0.1).
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -f .env.local ]; then
  echo "Missing .env.local — copy .env.example and fill in the secrets." >&2
  exit 1
fi
set -a
. ./.env.local
set +a
exec .venv/bin/gunicorn app:app \
  --bind "127.0.0.1:${PORT:-5000}" \
  --workers 1 --threads 4 --timeout 120
