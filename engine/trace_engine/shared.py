"""The detection logic the engine runs, imported from where it already lives.

TRACE's design rule is that detection logic exists in exactly one place: a
payload that scores one way in the scanner and another way at runtime is the
worst failure mode this project can have. So the engine does not carry its
own copies of the injection patterns, chain rules or IADS — it imports the
scanner's and detection service's modules directly. In a checkout they are
siblings (mcp-siem/scanner, mcp-siem/detection); the engine's Docker image
copies them into the same relative layout so this resolves identically there.
"""

import os
import sys
from pathlib import Path

_MCP_SIEM = Path(os.environ.get("TRACE_MCP_SIEM_DIR", Path(__file__).resolve().parents[2]))

# Appended, not prepended: these directories must never shadow the stdlib or
# the engine's own package.
for _sub in ("scanner", "detection"):
    _p = str(_MCP_SIEM / _sub)
    if _p not in sys.path:
        sys.path.append(_p)

from heuristics import SEVERITY_BY_CATEGORY, runtime_capability, score_tool  # noqa: E402  (scanner)
from iads import compute_iads  # noqa: E402  (detection)
from injection_detection import analyze_text  # noqa: E402  (scanner)
from sequence_rules import CHAIN_RULES, TOOL_CATEGORIES, detect_chains  # noqa: E402  (detection)

__all__ = [
    "CHAIN_RULES",
    "SEVERITY_BY_CATEGORY",
    "TOOL_CATEGORIES",
    "analyze_text",
    "compute_iads",
    "detect_chains",
    "runtime_capability",
    "score_tool",
]
