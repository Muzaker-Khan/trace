"""
Phase 4.3 — dangerous tool-call sequence/chain detection. Small, duplicated
category map (mirrors mcp-siem/scanner/heuristics.py's categories, kept
separate since detection/ and scanner/ are independently deployed services
for Stage A — see PLAN.md Phase 4).
"""

from dataclasses import dataclass

TOOL_CATEGORIES: dict[str, str] = {
    "get_api_key": "credential_access",
    "get_comments": "read",
    "get_current_time": "read",
    "send_email": "network_egress",
    "delete_file": "destructive_file_op",
    "sum": "compute",
    "multiply": "compute",
}

# (category seen first, category seen after, within N calls) -> chain name/severity.
# Mirrors the "toxic flow" concept from details.txt: individually-benign calls
# that form a dangerous chain when sequenced.
CHAIN_RULES = [
    {
        "name": "credential_exfiltration_chain",
        "first": "credential_access",
        "then": "network_egress",
        "window": 5,
        "severity": "critical",
    },
    {
        "name": "credential_to_destructive_chain",
        "first": "credential_access",
        "then": "destructive_file_op",
        "window": 5,
        "severity": "high",
    },
]


@dataclass
class ChainAlert:
    name: str
    severity: str
    first_tool: str
    second_tool: str
    evidence: str
    # Positions in the input sequence, so a streaming caller (the correlation
    # engine, mcp-siem/engine) can map an alert back to the exact events that
    # formed it instead of re-implementing the matching itself.
    first_index: int = -1
    second_index: int = -1


def default_category(tool: str) -> str:
    return TOOL_CATEGORIES.get(tool, "unknown")


def detect_chains(tool_call_sequence: list[str], categorize=default_category) -> list[ChainAlert]:
    """tool_call_sequence: ordered list of tool names as actually called in one session.

    `categorize` maps a tool name to its capability category. The default is
    the static map above; the correlation engine passes one backed by the
    scanner's heuristics so tools outside that map are still categorised.
    """
    alerts: list[ChainAlert] = []
    for i, tool in enumerate(tool_call_sequence):
        cat = categorize(tool)
        for rule in CHAIN_RULES:
            if cat != rule["first"]:
                continue
            window = tool_call_sequence[i + 1 : i + 1 + rule["window"]]
            for offset, later_tool in enumerate(window, start=1):
                later_cat = categorize(later_tool)
                if later_cat == rule["then"]:
                    alerts.append(
                        ChainAlert(
                            name=rule["name"],
                            severity=rule["severity"],
                            first_tool=tool,
                            second_tool=later_tool,
                            evidence=(
                                f"'{tool}' ({cat}) followed by '{later_tool}' ({later_cat}) "
                                f"within {rule['window']} calls — matches {rule['name']}"
                            ),
                            first_index=i,
                            second_index=i + offset,
                        )
                    )
    return alerts
