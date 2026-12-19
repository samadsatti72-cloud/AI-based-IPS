#!/usr/bin/env bash
# Run the demo app (8001) and the interceptor (8080) locally without Docker.
# Usage: scripts/run_local.sh   (Ctrl+C stops both)
set -euo pipefail
cd "$(dirname "$0")/.."

export DEMO_APP_PORT="${DEMO_APP_PORT:-8001}"
export UPSTREAM_URL="${UPSTREAM_URL:-http://127.0.0.1:${DEMO_APP_PORT}}"
export EVENTS_DB_PATH="${EVENTS_DB_PATH:-data/events.sqlite3}"
export MODE="${MODE:-learning}"

python -m demo_app &
APP_PID=$!
python -m interceptor &
PROXY_PID=$!
trap 'kill $APP_PID $PROXY_PID 2>/dev/null || true' EXIT INT TERM

echo "Unprotected app: http://127.0.0.1:${DEMO_APP_PORT}"
echo "Via interceptor: http://127.0.0.1:${PORT:-8080}  (mode=${MODE})"
echo "Events: python -m interceptor.events_cli"
wait
