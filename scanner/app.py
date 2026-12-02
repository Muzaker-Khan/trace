"""
TRACE scanner service. FastAPI wrapper exposing agent_scan_wrapper
so the console backend's TRACE connector can call it over HTTP instead
of shelling out to the CLI itself.

Limitation: a single hardcoded demo target (the vendored vulnerable MCP
server) rather than a target registry; scanning arbitrary
user-registered MCP servers is not supported yet.
"""

import os
from dataclasses import asdict

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from agent_scan_wrapper import full_scan, tool_inventory
from cisco_scanner_wrapper import scan_dependencies
from injection_detection import analyze_text

app = FastAPI(title="TRACE Scanner")

DEMO_TARGET_CONFIG = os.path.join(os.path.dirname(__file__), "demo_targets", "demo-mcp.json")
DEMO_TARGET_REQUIREMENTS = os.path.join(
    os.path.dirname(__file__), "demo_targets", "vulnerable_demo_server", "requirements.txt"
)


@app.get("/health")
def health():
    return {"ok": True}


class AnalyzeRequest(BaseModel):
    text: str
    source: str = "unspecified"


@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    """Run injection analysis over arbitrary text.

    Exists so the runtime path (detection, scanning tool *responses*
    for indirect prompt injection) uses the exact same detection logic as the
    static path, instead of a second copy that could silently drift. A
    payload caught in a tool description and the identical payload returned
    in a tool result must score the same — two implementations would not
    stay in step, and "detected statically but missed at runtime" is the
    worst possible failure mode for this class of attack.

    The verdict itself is `injection_detection.analyze_text`, which the
    correlation engine's workers also call in-process.
    """
    return {"source": req.source, **analyze_text(req.text or "")}


@app.get("/inventory")
def inventory():
    """Current tool contracts + hashes, for the backend's rug-pull /
    tool-mutation comparison."""
    try:
        return {"servers": tool_inventory(DEMO_TARGET_CONFIG)}
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))


@app.get("/scan")
def scan():
    # One interrogation per scan, reused for both findings and inventory.
    # Calling inspect twice (once for /scan, once for /inventory) doubled the
    # cost of probing every server AND could capture two different moments —
    # a server that mutates a tool between the two calls would be reported
    # inconsistently. Findings and contracts must describe the same instant.
    try:
        findings, inventory = full_scan(DEMO_TARGET_CONFIG)
        findings = [asdict(f) for f in findings]
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))

    # Cross-check: real CVE lookup against the target's actual
    # dependencies (cisco-ai-defense/mcp-scanner's vulnerable-package
    # analyzer, OSV-backed). Degrades to "no findings" rather than failing
    # the whole scan if the dependency file is clean or the analyzer errors.
    try:
        for dep_finding in scan_dependencies(DEMO_TARGET_REQUIREMENTS):
            findings.append(
                {
                    "source": "cisco-mcp-scanner",
                    "target": "vulnerable-demo-server",
                    "tool_name": None,
                    "category": "vulnerable_dependency",
                    "severity": dep_finding["severity"],
                    "evidence": f"{dep_finding['package']}: {dep_finding['summary']}",
                    "score": None,
                }
            )
    except Exception:
        pass

    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    return {
        "target": "vulnerable-demo-server",
        "totalFindings": len(findings),
        "bySeverity": by_severity,
        "findings": findings,
        "inventory": inventory,
    }
