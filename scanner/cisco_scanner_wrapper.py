"""
cisco-ai-defense/mcp-scanner as the cross-check scanner
(Apache-2.0, see CREDITS.md). Its tool-level analyzers (yara, behavioral,
prompt_defense against a live stdio server) turned out to need either an LLM
API key or produced no results in practice against our config-based target
(verified empirically, not assumed) — the one genuinely valuable, fully
offline capability is `vulnerable-package`, which queries real OSV/PyPI CVE
data against a project's dependency file. That's what this wraps.
"""

import json
import os
import subprocess

MCP_SCANNER_BIN = os.environ.get("MCP_SCANNER_BIN", "mcp-scanner")


def scan_dependencies(requirements_path: str) -> list[dict]:
    """Returns a list of {package, cve_ids, severity, fix_version, summary} dicts."""
    proc = subprocess.run(
        [MCP_SCANNER_BIN, "vulnerable-package", "--raw", "--no-deps", "--disable-pip", requirements_path],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if not proc.stdout.strip():
        return []

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    findings = []
    for entry in data:
        if not entry.get("findings"):
            continue
        analyzer = entry["findings"].get("vulnerable_package_analyzer")
        if not analyzer:
            continue
        findings.append(
            {
                "package": entry.get("package_name", "unknown"),
                "severity": analyzer.get("severity", "unknown").lower(),
                "summary": analyzer.get("threat_summary", entry.get("vulnerability_description", "")),
            }
        )
    return findings
