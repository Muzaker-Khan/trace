"""
TRACE's own tool-risk heuristics — the layer that works even when the
wrapped scanners (snyk/agent-scan, cisco mcp-scanner) can't reach an external
backend (e.g. no SNYK_TOKEN configured). Not a replacement for those tools'
real analysis — a fallback/complement so findings aren't 100% dependent on a
third-party account. See PLAN.md Phase 2 and CREDITS.md.

TEMP(stageA): keyword-based heuristics are deliberately simple for the
semester demo. Phase 4's detection engine is where real behavioral/semantic
analysis belongs — this module only looks at static tool name/description
text, never runtime behavior.
"""

import re
from dataclasses import dataclass

DANGEROUS_PATTERNS: dict[str, list[str]] = {
    "credential_access": [r"api[_-]?key", r"password", r"secret", r"token", r"credential"],
    "destructive_file_op": [r"delete[_-]?file", r"remove[_-]?file", r"rm\s", r"unlink"],
    "network_egress": [r"send[_-]?email", r"http[_-]?request", r"fetch[_-]?url", r"webhook", r"post[_-]?to"],
    "command_execution": [r"\bexec(ute)?\b", r"run[_-]?command", r"\bshell\b", r"subprocess", r"\beval\b"],
    "filesystem_write": [r"write[_-]?file", r"create[_-]?file", r"overwrite"],
}

SEVERITY_BY_CATEGORY = {
    "credential_access": "high",
    "destructive_file_op": "high",
    "network_egress": "medium",
    "command_execution": "critical",
    "filesystem_write": "medium",
}


@dataclass
class ToolRiskFinding:
    tool_name: str
    category: str
    severity: str
    evidence: str
    matched_pattern: str


def score_tool(tool_name: str, description: str) -> list[ToolRiskFinding]:
    """Check one tool's name+description against dangerous-capability patterns."""
    haystack = f"{tool_name} {description or ''}".lower()
    findings: list[ToolRiskFinding] = []
    for category, patterns in DANGEROUS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, haystack):
                findings.append(
                    ToolRiskFinding(
                        tool_name=tool_name,
                        category=category,
                        severity=SEVERITY_BY_CATEGORY[category],
                        evidence=f"Tool '{tool_name}' matches dangerous-capability pattern for {category}",
                        matched_pattern=pattern,
                    )
                )
                break  # one match per category is enough
    return findings


# What a call does at run time, read from the tool's name. score_tool above answers
# a scanner's question, "does anything about this tool look dangerous?", and a word
# anywhere in a description is reason enough to look. It is the wrong test for runtime
# rules, where "uses an API token" in a description made a weather lookup a credential
# read and "retrieval" matched `eval`. A verb in the name says what the call does.
_READ_VERBS = frozenset(
    "get list fetch read search find lookup look check verify validate scrape extract parse generate query retrieve "
    "download view show describe analyze analyse summarize calculate convert count enrich decrypt predict paginate".split()
)
_SECRET_NOUNS = frozenset("secret secrets password passwords passphrase credential credentials vault apikey keychain".split())
_SECRET_PAIRS = frozenset({("api", "key"), ("api", "keys"), ("access", "token"), ("auth", "token"), ("private", "key"), ("private", "keys"), ("ssh", "key"), ("secret", "key")})
_SECRET_READS = frozenset("get list fetch read search find lookup retrieve generate download view show dump export reveal open".split())
_SEND_VERBS = frozenset("send post publish tweet upload forward share notify broadcast transfer wire pay payout remit dispatch sms webhook".split())
_SEND_PAIRS = frozenset({("http", "request"), ("fetch", "url"), ("post", "to")})
_NOT_SENDING = frozenset("draft drafts scraper scrape".split())
_DELETE_VERBS = frozenset("delete remove erase wipe purge destroy drop truncate".split())
_WRITE_VERBS = frozenset("write create save append overwrite put update".split())
_FILE_NOUNS = frozenset("file files document documents doc docs page note notes".split())
_RUN_VERBS = frozenset("exec execute run eval shell bash".split())
_RUN_NOUNS = frozenset("command commands shell script scripts code bash cmd".split())


def _name_tokens(tool_name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", tool_name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def runtime_capability(tool_name: str) -> str | None:
    """The dangerous capability a tool's name states, or None if it states none.
    The first word decides whether a later word is an action or just the subject:
    get_sent_messages reads messages, and viber_send_text_message sends one."""
    tokens = _name_tokens(tool_name)
    if not tokens:
        return None
    first, words = tokens[0], set(tokens)
    adjacent = set(zip(tokens, tokens[1:]))
    # "verify_email_with_api_key" uses a key; it doesn't hand one over.
    secret = bool(words & _SECRET_NOUNS or adjacent & _SECRET_PAIRS) and "with" not in words
    if secret and (first in _SECRET_READS or first in _SECRET_NOUNS):
        return "credential_access"
    if adjacent & _SEND_PAIRS:
        return "network_egress"
    if first in _READ_VERBS:
        return None
    if words & _SEND_VERBS and not words & _NOT_SENDING:
        return "network_egress"
    if words & _RUN_VERBS and words & _RUN_NOUNS:
        return "command_execution"
    if words & _DELETE_VERBS and words & _FILE_NOUNS:
        return "destructive_file_op"
    if words & _WRITE_VERBS and words & _FILE_NOUNS:
        return "filesystem_write"
    return None


def score_tools(tools: list[dict]) -> list[ToolRiskFinding]:
    """tools: list of {"name": str, "description": str} from an MCP inspect/list_tools call."""
    findings: list[ToolRiskFinding] = []
    for tool in tools:
        findings.extend(score_tool(tool.get("name", ""), tool.get("description", "")))
    return findings
