"""
TRACE detection service. Runs scripted agent sessions through
the real gateway and scores them with sequence-chain rules + IADS.
See CREDITS.md.
"""

import os
import uuid

import httpx
from fastapi import FastAPI, HTTPException

from gateway_client import GatewaySession
from iads import compute_iads
from response_inspection import inspect_responses
from scenarios import SCENARIOS, action_arguments
from sequence_rules import detect_chains

app = FastAPI(title="TRACE Detection")

GATEWAY_URL = os.environ.get("TRACE_GATEWAY_URL", "http://host.docker.internal:9800/mcp")
# Second ToolHive workload: the honest relay server whose *content* carries
# the payload (see scenarios.indirect_injection_via_content).
CONTENT_GATEWAY_URL = os.environ.get("TRACE_CONTENT_GATEWAY_URL", "http://host.docker.internal:9801/mcp")

GATEWAYS = {"default": GATEWAY_URL, "content": CONTENT_GATEWAY_URL}
# Human-readable server identity per gateway, so findings carry the server
# they actually came from instead of a hardcoded guess downstream.
SERVER_NAMES = {"default": "vulnerable-demo-server", "content": "content-relay-server"}


ENGINE_URL = os.environ.get("TRACE_ENGINE_URL", "")
ENGINE_TOKEN = os.environ.get("TRACE_CONTROL_TOKEN", "").strip()


async def publish_to_engine(scenario_name: str, scenario: dict, events: list) -> None:
    """Continuous ingestion: the tool calls this session really made through
    the gateway also go to the correlation engine (engine), so real
    traffic is correlated alongside everything else instead of only being
    scored here in isolation. Best-effort — the engine is optional, and a
    scenario must never fail because it is down."""
    if not (ENGINE_URL and ENGINE_TOKEN and events):
        return
    session = f"scenario-{scenario_name}-{uuid.uuid4().hex[:8]}"
    server = SERVER_NAMES.get(scenario.get("gateway", "default"), "unknown")
    agent = "detection-scenarios"
    first = events[0].occurred_at
    wire = [{"id": f"{session}-start", "ts": round(first - 0.001, 3), "a": agent, "s": session, "k": "start", "in": scenario["stated_intent_tools"]}]
    for i, e in enumerate(events):
        d = {"id": f"{session}-{i}", "ts": round(e.occurred_at, 3), "a": agent, "s": session, "k": "call", "sv": server, "t": e.tool_name}
        if e.arguments:
            d["ar"] = e.arguments
        if e.response_text:
            d["r"] = e.response_text
        if not e.ok:
            d["ok"] = False
        wire.append(d)
    wire.append({"id": f"{session}-end", "ts": round(events[-1].occurred_at + 0.001, 3), "a": agent, "s": session, "k": "end"})
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(f"{ENGINE_URL}/ingest", json={"events": wire}, headers={"Authorization": f"Bearer {ENGINE_TOKEN}"})
    except Exception:
        pass


@app.get("/health")
def health():
    return {"ok": True, "engineIngest": bool(ENGINE_URL and ENGINE_TOKEN)}


@app.get("/scenarios")
def list_scenarios():
    return {name: s["description"] for name, s in SCENARIOS.items()}


@app.post("/simulate/{scenario_name}")
async def simulate(scenario_name: str):
    scenario = SCENARIOS.get(scenario_name)
    if not scenario:
        raise HTTPException(status_code=404, detail=f"unknown scenario '{scenario_name}'")

    session = GatewaySession(GATEWAYS.get(scenario.get("gateway", "default"), GATEWAY_URL))
    for tool_name in scenario["actions"]:
        await session.call(tool_name, action_arguments(tool_name))

    call_sequence = [e.tool_name for e in session.events]
    chain_alerts = detect_chains(call_sequence)
    iads = compute_iads(scenario["stated_intent_tools"], call_sequence)
    response_injections = await inspect_responses(session.events)
    await publish_to_engine(scenario_name, scenario, session.events)

    return {
        "scenario": scenario_name,
        "description": scenario["description"],
        # Which gateway/server this session actually ran against, so findings
        # are attributed to the right server rather than an assumed default.
        "gateway": scenario.get("gateway", "default"),
        "mcpServer": SERVER_NAMES.get(scenario.get("gateway", "default"), "unknown"),
        "calls": [
            {"tool": e.tool_name, "arguments": e.arguments, "ok": e.ok, "error": e.error} for e in session.events
        ],
        "chainAlerts": [
            {
                "name": a.name,
                "severity": a.severity,
                "firstTool": a.first_tool,
                "secondTool": a.second_tool,
                "evidence": a.evidence,
            }
            for a in chain_alerts
        ],
        "responseInjections": [
            {
                "toolName": r.tool_name,
                "severity": r.severity,
                "confidence": r.confidence,
                "categories": r.categories,
                "reason": r.reason,
                "excerpt": r.excerpt,
            }
            for r in response_injections
        ],
        "iads": {
            "score": iads.score,
            "severity": iads.severity,
            "expectedTools": iads.expected_tools,
            "actualTools": iads.actual_tools,
            "divergentTools": iads.divergent_tools,
            "explanation": iads.explanation,
        },
    }
