#!/usr/bin/env bash
# Runs NEXUS on this computer without Docker (API on :8000, dashboard on :3000).
#
#   ./run.sh --demo    sample agents, policies, servers and sign-ins
#   ./run.sh           empty; create your first user with:
#                      cd backend && ./venv/bin/python -m nexus.cli create-user --email you@example.com --role super_admin
#   add --lite         use the small dashboard without Node (on :8080)
set -euo pipefail
cd "$(dirname "$0")"

LITE=false
for arg in "$@"; do
  case "$arg" in
    --demo) export NEXUS_DEMO_MODE=true NEXUS_ALLOW_DYNAMIC_SERVERS=true NEXUS_DATA_DIR="$PWD/backend/.data-demo" ;;
    --lite) LITE=true ;;
    *) sed -n '2,9p' "$0"; exit 1 ;;
  esac
done
if [ -f .env ]; then set -a; . ./.env; set +a; fi

PYTHON=${PYTHON:-python3}
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "Python 3.12 or newer is required (set PYTHON=...)"; exit 1; }
if [ ! -x backend/venv/bin/uvicorn ] || [ backend/requirements.txt -nt backend/venv/.installed ]; then
  echo "Installing backend dependencies..."
  "$PYTHON" -m venv backend/venv
  backend/venv/bin/pip install --quiet --require-hashes -r backend/requirements.txt
  touch backend/venv/.installed
fi

if [ "$LITE" = true ]; then
  WEB=frontend-lite; PORT=8080
else
  WEB=frontend/out; PORT=3000
  if [ ! -d frontend/node_modules ]; then (cd frontend && npm ci --no-audit --no-fund); fi
  if [ ! -d frontend/out ] || [ -n "$(find frontend/app frontend/components frontend/lib frontend/package.json -newer frontend/out -print -quit)" ]; then
    echo "Building the dashboard..."
    (cd frontend && npm run build)
    touch frontend/out
  fi
  echo 'window.NEXUS_API_BASE = "http://" + location.hostname + ":8000";' > frontend/out/config.js
fi

trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
(cd backend && exec ./venv/bin/uvicorn nexus.main:app --host 127.0.0.1 --port 8000 --no-access-log) &
"$PYTHON" -m http.server "$PORT" --bind 127.0.0.1 --directory "$WEB" >/dev/null 2>&1 &

for _ in $(seq 60); do curl -sf http://127.0.0.1:8000/api/health/live >/dev/null && break; sleep 0.5; done
cat <<MSG

  Dashboard   http://127.0.0.1:$PORT
  API docs    http://127.0.0.1:8000/docs
  MCP         http://127.0.0.1:8000/mcp  (Streamable HTTP, agent API key as bearer token)

Press Ctrl+C to stop.
MSG
wait
