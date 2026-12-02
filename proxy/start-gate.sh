#!/usr/bin/env bash
# Starts the gate in front of the demo workloads from start-demo.sh, so that an alert stops a risky
# call as it happens, with no restart and no session dropped. Agents connect here and not to the
# workloads: http://127.0.0.1:9900/{demo,content,memory}/mcp, each sending an X-Trace-Session
# header per agent run.
#
# Usage: ./start-gate.sh [detector]   (cascade by default, which needs a local Ollama)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

# Shared with the control API, whose /block endpoint reaches the gate with it.
TRACE_CONTROL_TOKEN="$(tr -d '\r\n' < .control-token)"
export TRACE_CONTROL_TOKEN

cd ../engine
exec .venv/Scripts/python.exe -m trace_engine gate \
  --upstream demo=http://127.0.0.1:9800/mcp \
  --upstream content=http://127.0.0.1:9801/mcp \
  --upstream memory=http://127.0.0.1:9802/mcp \
  --listen 9900 \
  --detector "${1:-cascade}"
