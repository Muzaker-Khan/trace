#!/usr/bin/env bash
# Stands up the runtime gateway demo: a persistent "toolhive host"
# container (sibling-container pattern — mounts docker.sock so ToolHive can
# launch/manage MCP server containers as peers) running the vendored demo MCP server as a sandboxed,
# Cedar-policy-enforced workload.
#
# Known limit: --isolate-network=false. ToolHive's egress-proxy sandbox writes
# a temp squid config path that only resolves when thv runs directly on the
# host, not inside a sibling container talking to the host daemon over a
# socket (bind-mount source paths don't cross that boundary). So the MCP
# servers started here are NOT network-isolated, and CVE-2026-58197 (a
# sandboxed server reaching host services through host.docker.internal) is
# kept out only by ToolHive being newer than its fix, not by isolation. For a
# deployment that monitors untrusted servers, run thv on the host itself and
# drop this flag.
#
# Usage: ./start-demo.sh   (idempotent — safe to re-run)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# No-op on real Linux/WSL bash; on Git Bash for Windows this stops MSYS from
# mangling absolute-looking paths like /var/run/docker.sock into a Windows
# path before Docker ever sees them.
export MSYS_NO_PATHCONV=1

echo "== building images =="
docker build -q -t trace-proxy:dev . >/dev/null
docker build -q -t trace-demo-target:dev ../scanner/demo_targets/vulnerable_demo_server >/dev/null
# Second workload: honest relay server whose *returned content* carries the
# payload — exercises runtime response inspection, which static
# scanning structurally cannot cover.
docker build -q -t trace-content-target:dev ../scanner/demo_targets/poisoned_content_server >/dev/null

echo "== ensuring state volumes exist =="
docker volume create trace-toolhive-state >/dev/null
docker volume create trace-toolhive-state-cfg >/dev/null

# Shared secret for the control API. Generated once and reused, so
# the backend and this container agree without anyone copying a value by hand.
# Gitignored — it is a live credential, not config. The control API refuses
# every privileged request when this is absent, so a failure to generate it
# leaves the system inert rather than open.
CONTROL_TOKEN_FILE="$(pwd)/.control-token"
if [ ! -s "$CONTROL_TOKEN_FILE" ]; then
  openssl rand -hex 32 > "$CONTROL_TOKEN_FILE"
  echo "   generated new control token -> .control-token"
fi
CONTROL_TOKEN="$(tr -d '\r\n' < "$CONTROL_TOKEN_FILE")"

echo "== (re)starting toolhive host container (also serves the control API on :8300) =="
docker rm -f trace-toolhive-host >/dev/null 2>&1 || true
docker run -d --name trace-toolhive-host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v trace-toolhive-state:/root/.local/share/toolhive \
  -v trace-toolhive-state-cfg:/root/.config/toolhive \
  -v "$(pwd):/proxy-config" \
  -p 127.0.0.1:9800-9810:9800-9810 \
  -p 127.0.0.1:8300:8300 \
  -e TRACE_CONTROL_TOKEN="$CONTROL_TOKEN" \
  -e TRACE_GATE_URL=http://host.docker.internal:9900 \
  trace-proxy:dev >/dev/null

# Fresh runtime copy of the policy every start — the /quarantine
# endpoint mutates this file in place, so resetting it here makes
# ./start-demo.sh a reliable "back to clean baseline" command instead of
# accumulating quarantine rules across demo runs. authz-config.json itself
# (the tracked baseline) is never touched.
cp authz-config.json authz-config.runtime.json

sleep 2
echo "== launching demo-target workload under ToolHive (Cedar authz enforced) =="
docker exec trace-toolhive-host thv rm demo-target >/dev/null 2>&1 || true
docker exec trace-toolhive-host thv run \
  --name demo-target \
  --transport stdio \
  --proxy-port 9800 \
  --host 0.0.0.0 \
  --isolate-network=false \
  --audit-config /proxy-config/audit-config.json \
  --authz-config /proxy-config/authz-config.runtime.json \
  trace-demo-target:dev

echo "== launching content-relay workload (indirect-injection demo target) =="
docker exec trace-toolhive-host thv rm content-target >/dev/null 2>&1 || true
docker exec trace-toolhive-host thv run \
  --name content-target \
  --transport stdio \
  --proxy-port 9801 \
  --host 0.0.0.0 \
  --isolate-network=false \
  --audit-config /proxy-config/audit-config.json \
  --authz-config /proxy-config/authz-config.runtime.json \
  trace-content-target:dev

# The official MCP memory server (modelcontextprotocol/servers, MIT): its answers are what the gate
# has to take a poisoned note out of.
echo "== launching memory workload =="
docker exec trace-toolhive-host thv rm memory-target >/dev/null 2>&1 || true
docker exec trace-toolhive-host thv run \
  --name memory-target \
  --transport stdio \
  --proxy-port 9802 \
  --host 0.0.0.0 \
  --isolate-network=false \
  --audit-config /proxy-config/audit-config.json \
  --authz-config /proxy-config/authz-config.runtime.json \
  mcp/memory

sleep 3
docker exec trace-toolhive-host thv list --all
echo
echo "MCP endpoints:"
echo "  http://localhost:9800/mcp  vulnerable-demo-server (delete_file forbidden by policy)"
echo "  http://localhost:9801/mcp  content-relay-server (clean tools, poisoned responses)"
echo "  http://localhost:9802/mcp  official MCP memory server"
echo
echo "To stop risky calls as they happen, with no restart: ./start-gate.sh"
