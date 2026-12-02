"""OCSF 1.9 output for engine events and alerts.

Closes the interoperability gap the MCP-XDR research report (2026-10-25,
§10.2 #7) recorded — "the current payload is OCSF-inspired but incomplete" —
using what the 2026-10-31 research found current:

  tool call -> API Activity (class 6003, category 6) with the AI Operation
               profile, which OCSF 1.9.0 (2026-08) lists as applicable to 6003
  alert     -> Detection Finding (class 2004, category 2); ATLAS technique
               ids go in `attacks`, the events that proved it in `evidences`

Mapping only: these records have not been run through ocsf-validator yet,
so TRACE does not claim schema compliance (the same report, §10.3: don't
claim standards compliance without validation).
"""

from __future__ import annotations

from .rules import RULES

OCSF_VERSION = "1.9.0"
PRODUCT = {"name": "TRACE", "vendor_name": "TRACE (Tool Risk Analysis, Correlation, and Enforcement)", "feature": {"name": "correlation-engine"}}
SEVERITY_ID = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def event_to_ocsf(ev: dict) -> dict:
    """ToolEvent wire dict -> OCSF API Activity (6003)."""
    activity_id = 99  # Other: an MCP tools/call has no CRUD equivalent
    ok = ev.get("ok", True)
    record = {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "activity_name": "Tool Execution",
        "type_uid": 6003 * 100 + activity_id,
        "time": int(ev["ts"] * 1000),
        "severity_id": 1,
        "status_id": 1 if ok else 2,
        "status": "Success" if ok else "Failure",
        "status_detail": ev.get("out") or None,
        "api": {"operation": "tools/call", "service": {"name": ev.get("sv", "")}, "request": {"uid": ev["id"]}},
        "resources": [{"name": ev.get("t", ""), "type": "MCP Tool", "group": {"name": ev.get("sv", "")}}],
        "actor": {"user": {"uid": ev["a"]}},
        "metadata": {"version": OCSF_VERSION, "product": PRODUCT, "uid": ev["id"], "profiles": ["ai_operation"], "correlation_uid": ev["s"]},
        # AI Operation profile attribute (OCSF 1.8/1.9): the AI agent that
        # acted — distinct from OCSF's security-sensor `agent` object.
        "ai_agent": {"name": ev["a"]},
        "unmapped": {"arguments": ev.get("ar") or {}},
    }
    return {k: v for k, v in record.items() if v is not None}


def alert_to_ocsf(alert: dict) -> dict:
    """Alert wire dict (see model.Alert.to_wire) -> OCSF Detection Finding (2004)."""
    rule = alert["rule"]
    meta = RULES.get(rule, {})
    sev = alert.get("sev", "medium")
    return {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 2004 * 100 + 1,
        "time": int(alert["ts"] * 1000),
        "severity_id": SEVERITY_ID.get(sev, 0),
        "severity": sev.capitalize(),
        "status_id": 1,
        "finding_info": {
            "uid": alert["id"],
            "title": rule.replace("_", " "),
            "desc": meta.get("description", ""),
            "types": [rule, f"key:{meta.get('key', 'unknown')}"],
            "related_events_uid": alert.get("e", []),
            "src_url": None,
        },
        "attacks": [{"technique": {"uid": t}, "version": "ATLAS 2026.10"} for t in (alert.get("d") or {}).get("atlas", [])],
        "evidences": [{"data": {k: v for k, v in (alert.get("d") or {}).items() if k != "atlas"}}],
        "metadata": {
            "version": OCSF_VERSION,
            "product": PRODUCT,
            "uid": alert["id"],
            "correlation_uid": alert.get("key"),
            "logged_time": int((alert.get("sk") or alert["ts"]) * 1000),
        },
        "unmapped": {"found_by": alert.get("o"), "correlation_key": meta.get("key")},
    }
