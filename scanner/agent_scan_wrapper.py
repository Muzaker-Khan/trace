"""
Thin wrapper around the snyk/agent-scan CLI (Apache-2.0 — see CREDITS.md).

Two modes, both normalized into the same finding shape:
- `inspect`: lists each MCP server's tools/prompts/resources without calling
  out to Snyk's backend. Works with no account/token. TRACE's own
  heuristics.py runs against this to produce findings even with zero
  external configuration.
- `scan`: agent-scan's real risk-scoring analysis. Requires a SNYK_TOKEN env
  var (free Snyk account). If present, we merge its risk_indexes in as
  additional, higher-confidence findings; if absent, we skip it rather than
  failing the whole request.
"""

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass

from heuristics import score_tools
from injection_detection import assess_tools

AGENT_SCAN_BIN = os.environ.get("AGENT_SCAN_BIN", "snyk-agent-scan")

# The "shadow/unregistered MCP server" check, kept simple: an allowlist of
# server names the organization has approved. Anything discovered in a scanned
# config that isn't on this list is the "someone stood up their own unvetted
# MCP server" threat: flag it, don't silently trust it just because it
# responded to an MCP handshake.
APPROVED_SERVERS = {
    s.strip() for s in os.environ.get("TRACE_APPROVED_SERVERS", "vulnerable-demo-server").split(",") if s.strip()
}


@dataclass
class Finding:
    source: str  # "heuristic" | "agent-scan"
    target: str  # mcp server name
    tool_name: str | None
    category: str
    severity: str  # informational|low|medium|high|critical
    evidence: str
    score: int | None = None  # agent-scan's 0-1000 score, if available


def _run(args: list[str], timeout: int = 60) -> tuple[int, str, str]:
    proc = subprocess.run(
        [AGENT_SCAN_BIN, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def inspect_tools(config_path: str) -> dict[str, list[dict]]:
    """Returns {server_name: [{"name":..., "description":...}, ...]}.

    Real `inspect --json` shape (agent-scan v0.6.3, verified empirically —
    not just from docs, which were slightly off): a dict keyed by config
    path, each value has `servers: [{name, signature: {tools: [...]}}]`.
    """
    code, stdout, stderr = _run(["inspect", config_path, "--dangerously-run-mcp-servers", "--json"])
    if code != 0 or not stdout.strip():
        raise RuntimeError(f"agent-scan inspect failed (exit {code}): {stderr[:500]}")

    data = json.loads(stdout)
    result: dict[str, list[dict]] = {}
    for path_entry in data.values():
        for server in path_entry.get("servers", []):
            name = server.get("name", "unknown-server")
            tools = server.get("signature", {}).get("tools", [])
            result[name] = [{"name": t.get("name", ""), "description": t.get("description", "")} for t in tools]
    return result


def risk_scan(config_path: str) -> list[Finding]:
    """Runs agent-scan's real analysis. Returns [] (not an error) if SNYK_TOKEN
    isn't set, the CLI fails, or the response doesn't match the documented
    v0.6+ shape — this is a bonus layer on top of inspect_tools()/heuristics,
    never load-bearing, so any surprise here should degrade quietly rather
    than break the whole scan. NOTE: this schema is documented but not yet
    empirically verified against live output the way inspect_tools() was
    (that needs a real SNYK_TOKEN to test) — re-verify once one is available.
    """
    if not os.environ.get("SNYK_TOKEN"):
        return []

    try:
        code, stdout, stderr = _run(["scan", config_path, "--dangerously-run-mcp-servers", "--json"], timeout=120)
        if not stdout.strip():
            return []

        data = json.loads(stdout)
        findings: list[Finding] = []
        for entry in data.get("scan_path_responses", []):
            target = entry.get("client") or entry.get("path") or "unknown"
            for server in entry.get("server_risks", []):
                server_name = server.get("name", target)
                for risk_name, risk in (server.get("risk_indexes") or {}).items():
                    score = risk.get("score", 0)
                    findings.append(
                        Finding(
                            source="agent-scan",
                            target=server_name,
                            tool_name=None,
                            category=risk_name,
                            severity=_severity_from_score(score),
                            evidence=risk.get("evidence", risk_name),
                            score=score,
                        )
                    )
        return findings
    except Exception:
        return []


def _severity_from_score(score: int) -> str:
    if score >= 800:
        return "critical"
    if score >= 500:
        return "high"
    if score >= 200:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def heuristic_findings(tools_by_server: dict[str, list[dict]]) -> list[Finding]:
    findings: list[Finding] = []
    for server_name, tools in tools_by_server.items():
        for tf in score_tools(tools):
            findings.append(
                Finding(
                    source="heuristic",
                    target=server_name,
                    tool_name=tf.tool_name,
                    category=tf.category,
                    severity=tf.severity,
                    evidence=tf.evidence,
                )
            )
    return findings


def shadow_server_findings(tools_by_server: dict[str, list[dict]]) -> list[Finding]:
    findings: list[Finding] = []
    for server_name in tools_by_server:
        if server_name not in APPROVED_SERVERS:
            findings.append(
                Finding(
                    source="shadow-server-detection",
                    target=server_name,
                    tool_name=None,
                    category="shadow_mcp_server",
                    severity="high",
                    evidence=(
                        f"'{server_name}' responded to an MCP handshake but is not on the approved-server "
                        f"allowlist ({sorted(APPROVED_SERVERS)}) — unregistered/unvetted MCP server."
                    ),
                )
            )
    return findings


def build_inventory(tools_by_server: dict[str, list[dict]]) -> dict[str, list[dict]]:
    """Per-server tool inventory with a stable hash of each tool's contract.

    Feeds rug-pull / tool-mutation detection: the scanner is stateless, so it
    reports *what the contract is now*, and the backend (which has Postgres)
    compares that against what it was last time. Whitespace is normalized
    before hashing so reformatting alone doesn't read as a behavioural change
    — only real wording changes do.

    Takes an already-fetched tool listing rather than fetching its own, so
    findings and contracts always describe the same interrogation.
    """
    inventory: dict[str, list[dict]] = {}
    for server_name, tools in tools_by_server.items():
        entries = []
        for t in tools:
            description = t.get("description", "") or ""
            normalized = " ".join(description.split())
            entries.append(
                {
                    "name": t.get("name", ""),
                    "description": description,
                    "descriptionHash": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
                }
            )
        inventory[server_name] = entries
    return inventory


def injection_findings(tools_by_server: dict[str, list[dict]]) -> list[Finding]:
    """Tool-poisoning / prompt-injection in tool descriptions — the attack
    class heuristics.py's capability matching structurally cannot see."""
    findings: list[Finding] = []
    for server_name, tools in tools_by_server.items():
        for inj in assess_tools(tools):
            findings.append(
                Finding(
                    source="injection-detection",
                    target=server_name,
                    tool_name=inj.tool_name,
                    category=f"prompt_injection:{'+'.join(inj.categories)}",
                    severity=inj.severity,
                    evidence=inj.evidence,
                    score=int(inj.confidence * 1000),
                )
            )
    return findings


def tool_inventory(config_path: str) -> dict[str, list[dict]]:
    """Standalone inventory fetch, for callers that want contracts only."""
    return build_inventory(inspect_tools(config_path))


def full_scan(config_path: str) -> tuple[list[Finding], dict[str, list[dict]]]:
    """Returns (findings, inventory) from a single interrogation of every
    configured server — see the note in app.py's /scan on why these must
    come from the same probe rather than two independent ones."""
    tools_by_server = inspect_tools(config_path)
    findings = heuristic_findings(tools_by_server)
    findings.extend(injection_findings(tools_by_server))
    findings.extend(shadow_server_findings(tools_by_server))
    findings.extend(risk_scan(config_path))
    return findings, build_inventory(tools_by_server)
