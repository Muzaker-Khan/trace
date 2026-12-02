#!/usr/bin/env bash
# Starts the TRACE correlation engine: Redis + engine API + correlator + N
# workers (docker compose), sharing the proxy's control token so the backend
# can drive the engine's privileged endpoints with the credential it already
# has. See docs/ARCHITECTURE.md.
#
# Usage: ./start-engine.sh [workers]   (default 3; idempotent)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export MSYS_NO_PATHCONV=1

WORKERS="${1:-3}"
TOKEN_FILE="proxy/.control-token"
if [ ! -s "$TOKEN_FILE" ]; then
  # Same generation as proxy/start-demo.sh, so whichever runs first creates it.
  openssl rand -hex 32 > "$TOKEN_FILE"
  echo "   generated new control token -> $TOKEN_FILE"
fi
export TRACE_CONTROL_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"

mkdir -p results
# The ad-hoc benchmark broker (if one was started by hand) holds :6380.
docker rm -f trace-redis >/dev/null 2>&1 || true

docker compose up -d --build redis engine-api engine-correlator
docker compose up -d --scale engine-worker="$WORKERS" engine-worker
# Gateway audit collector: only if the ToolHive gateway (proxy/start-demo.sh)
# has created its state volume — otherwise there is nothing to tail yet.
if docker volume inspect trace-toolhive-state >/dev/null 2>&1; then
  docker compose --profile gateway up -d engine-collector
  echo "gateway audit collector: on (tailing ToolHive audit logs)"
else
  echo "gateway audit collector: off — run proxy/start-demo.sh, then re-run this script"
fi
echo
echo "engine API:  http://127.0.0.1:8400/status   workers: $WORKERS"
echo "scale:       docker compose up -d --scale engine-worker=N engine-worker"
