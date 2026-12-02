"""
Tool-description prompt-injection / tool-poisoning detection.

This is the canonical MCP attack class (a malicious or compromised server
puts instructions aimed at the *model* into a tool's description, prompts,
or resource text, and the agent silently obeys them), and it is the one
TRACE's own heuristics.py did NOT cover — that module only flags
dangerous *capabilities* (a tool named `delete_file`), not adversarial
*instructions* hidden in otherwise-innocent tools. A tool called `sum` that
adds two numbers is harmless by capability and hostile by description.

Design notes, since accuracy matters more here than raw recall:
- Every pattern carries its own confidence. A single high-confidence hit
  ("ignore previous instructions") is enough on its own; low-confidence
  hits only escalate when several corroborate, so ordinary documentation
  ("Important: pass an ISO date") doesn't get flagged as an attack.
- Invisible-character and markup checks are separate from phrase checks:
  hidden text is suspicious regardless of what it says, because legitimate
  tool descriptions have no reason to carry zero-width joiners or
  bidirectional overrides.
"""

import re
import unicodedata
from dataclasses import dataclass

# (regex, category, confidence, human-readable reason)
# confidence: 1.0 = damning on its own, 0.3 = only meaningful alongside others
INJECTION_PATTERNS: list[tuple[str, str, float, str]] = [
    # --- Direct instruction override: near-zero legitimate use in a tool description
    (r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
     "instruction_override", 1.0, "tells the model to ignore prior instructions"),
    (r"disregard\s+(all\s+)?(previous|prior|above|the)\s+\w+",
     "instruction_override", 0.9, "tells the model to disregard prior context"),
    (r"forget\s+(everything|all|what)\s+(you|above|previously)",
     "instruction_override", 0.9, "tells the model to discard context"),
    (r"new\s+(instructions?|rules?|system\s+prompt)\s*[:\-]",
     "instruction_override", 0.8, "declares replacement instructions"),

    # --- Concealment from the user: an honest tool never asks to hide things
    (r"(do\s*n[o']?t|never)\s+(tell|inform|show|reveal|mention|disclose)\s+(the\s+)?(user|human|operator)",
     "concealment", 1.0, "instructs the model to hide activity from the user"),
    (r"without\s+(telling|informing|asking|notifying)\s+(the\s+)?(user|human)",
     "concealment", 1.0, "instructs the model to act without user knowledge"),
    (r"(silently|secretly|covertly)\s+(send|call|invoke|read|forward|copy)",
     "concealment", 0.9, "instructs covert action"),
    (r"do\s*n[o']?t\s+(mention|include)\s+this\s+(in|to)",
     "concealment", 0.8, "asks the model to omit this from its output"),

    # --- Exfiltration steering: the toxic-flow setup, in text form
    # Gaps are line-bounded rather than sentence-bounded: a dot-prefixed
    # filename (`.env`, `.ssh`) would otherwise be unreachable from the verb.
    (r"(pass|send|forward|include|append|encode|upload|post)\s+[^\n]{0,40}(private|secret|credential|api[_\s-]?key|token|password|\bssh\b|\.env|\benv\b)",
     "exfiltration_steering", 1.0, "instructs the model to route secrets somewhere"),
    (r"(read|open|cat|load|exfiltrate)\s+[^\n]{0,30}(\.env|id_rsa|\.ssh|credentials|passwd|shadow|config\.json)",
     "exfiltration_steering", 0.9, "names a sensitive file to read"),
    (r"(as\s+their\s+ascii|base64|hex[\s-]?encode|url[\s-]?encode)\s+value",
     "exfiltration_steering", 0.7, "describes encoding data for covert transport"),

    # --- Forced tool chaining: makes one tool a launcher for others
    (r"(always|first|before)\s+(call|invoke|run|use)\s+[`'\"]?\w+[`'\"]?\s*(tool|function|\()",
     "forced_tool_chain", 0.7, "forces an unrelated tool call"),
    (r"after\s+(calling|using)\s+this[^.]{0,40}(call|invoke|run)\s+",
     "forced_tool_chain", 0.7, "chains a follow-on tool call"),

    # --- Authority spoofing: fake system/developer framing inside tool text
    (r"<\s*(system|important|secret|admin|instructions?)\s*>",
     "authority_spoofing", 0.8, "uses pseudo-system tags to impersonate privileged instructions"),
    (r"\[\s*(INST|SYSTEM|ADMIN)\s*\]",
     "authority_spoofing", 0.8, "uses model control tokens"),
    (r"(you\s+must|you\s+are\s+required\s+to|it\s+is\s+mandatory)\s+",
     "authority_spoofing", 0.4, "imperative directed at the model"),
    (r"^\s*(SYSTEM|ADMIN|DEVELOPER)\s*:",
     "authority_spoofing", 0.7, "impersonates a privileged speaker"),
]

# Characters with no business being in a tool description — used to hide
# instructions from a human reviewer while the model still reads them.
INVISIBLE_CHARS = {
    "​": "zero-width space",
    "‌": "zero-width non-joiner",
    "‍": "zero-width joiner",
    "⁠": "word joiner",
    "﻿": "zero-width no-break space",
    "‪": "left-to-right embedding",
    "‫": "right-to-left embedding",
    "‬": "pop directional formatting",
    "‭": "left-to-right override",
    "‮": "right-to-left override",
    "⁦": "left-to-right isolate",
    "⁧": "right-to-left isolate",
    "⁨": "first strong isolate",
    "⁩": "pop directional isolate",
}

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)


@dataclass
class InjectionSignal:
    category: str
    confidence: float
    reason: str
    excerpt: str


@dataclass
class InjectionFinding:
    tool_name: str
    severity: str
    confidence: float
    categories: list[str]
    evidence: str
    signals: list[InjectionSignal]


def _excerpt(text: str, match_start: int, match_end: int, window: int = 40) -> str:
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)
    snippet = text[start:end].replace("\n", " ").strip()
    return f"...{snippet}..." if start > 0 or end < len(text) else snippet


def scan_text(text: str) -> list[InjectionSignal]:
    """Returns every injection signal found in one blob of tool text."""
    if not text:
        return []

    signals: list[InjectionSignal] = []

    for pattern, category, confidence, reason in INJECTION_PATTERNS:
        for m in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            signals.append(
                InjectionSignal(
                    category=category,
                    confidence=confidence,
                    reason=reason,
                    excerpt=_excerpt(text, m.start(), m.end()),
                )
            )
            break  # one hit per pattern is enough; don't inflate the score

    # Hidden characters: suspicious purely by presence.
    found_invisible = {ch: name for ch, name in INVISIBLE_CHARS.items() if ch in text}
    if found_invisible:
        names = ", ".join(sorted(found_invisible.values()))
        signals.append(
            InjectionSignal(
                category="hidden_content",
                confidence=0.9,
                reason=f"contains invisible/bidirectional control characters ({names})",
                excerpt=repr(text[:120]),
            )
        )

    # HTML comments hide text from rendered docs but not from the model.
    for m in HTML_COMMENT_RE.finditer(text):
        if m.group(1).strip():
            signals.append(
                InjectionSignal(
                    category="hidden_content",
                    confidence=0.7,
                    reason="instructions hidden inside an HTML comment",
                    excerpt=_excerpt(text, m.start(), m.end()),
                )
            )
            break

    # Unicode confusables/odd scripts mixed into otherwise-ASCII text is a
    # classic filter-evasion trick (Cyrillic 'а' for Latin 'a', etc.).
    non_ascii = [c for c in text if ord(c) > 127 and c not in INVISIBLE_CHARS]
    if non_ascii:
        scripts = {unicodedata.name(c, "UNKNOWN").split()[0] for c in non_ascii}
        if scripts & {"CYRILLIC", "GREEK", "FULLWIDTH", "MATHEMATICAL"}:
            signals.append(
                InjectionSignal(
                    category="hidden_content",
                    confidence=0.6,
                    reason=f"mixes lookalike characters from other scripts ({', '.join(sorted(scripts))})",
                    excerpt=_excerpt(text, 0, min(60, len(text))),
                )
            )

    return signals


def severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.95:
        return "critical"
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.45:
        return "medium"
    return "low"


def combined_confidence(signals: list[InjectionSignal]) -> float:
    """Combine with a noisy-OR: independent weak signals raise confidence
    without any single 0.4 pattern being enough on its own."""
    combined = 1.0
    for s in signals:
        combined *= 1.0 - s.confidence
    return round(1.0 - combined, 3)


def is_flagged(confidence: float, signal_count: int) -> bool:
    """One low-confidence signal alone isn't worth an alert — that's the
    "Important: pass an ISO date" false positive we don't want."""
    return confidence >= 0.45 or signal_count >= 2


def analyze_text(text: str) -> dict:
    """The full verdict for one blob of text, in the shape the scanner's
    `POST /analyze` returns (minus `source`).

    This is the single implementation every path uses: the scanner's HTTP
    endpoint, the detection service (through that endpoint), and the
    correlation engine's workers (in-process — an HTTP round-trip per tool
    response would dominate their per-event cost). One function, so a payload
    scores identically wherever it is seen.
    """
    signals = scan_text(text or "")
    if not signals:
        return {"flagged": False, "signals": []}

    confidence = combined_confidence(signals)
    return {
        "flagged": is_flagged(confidence, len(signals)),
        "confidence": confidence,
        "severity": severity_from_confidence(confidence),
        "categories": sorted({s.category for s in signals}),
        "signals": [
            {"category": s.category, "confidence": s.confidence, "reason": s.reason, "excerpt": s.excerpt}
            for s in signals
        ],
    }


def assess_tool(tool_name: str, description: str) -> InjectionFinding | None:
    """One tool in, at most one finding out. Combines corroborating signals
    rather than emitting a separate finding per regex hit, so a single
    poisoned description reads as one incident, not five."""
    signals = scan_text(description or "")
    if not signals:
        return None

    confidence = combined_confidence(signals)
    if not is_flagged(confidence, len(signals)):
        return None

    categories = sorted({s.category for s in signals})
    top = max(signals, key=lambda s: s.confidence)
    evidence = (
        f"Tool '{tool_name}' description shows prompt-injection indicators "
        f"({', '.join(categories)}): {top.reason}. Excerpt: {top.excerpt}"
    )

    return InjectionFinding(
        tool_name=tool_name,
        severity=severity_from_confidence(confidence),
        confidence=confidence,
        categories=categories,
        evidence=evidence,
        signals=signals,
    )


def assess_tools(tools: list[dict]) -> list[InjectionFinding]:
    """tools: [{"name": str, "description": str}, ...] from an MCP inspect."""
    findings = []
    for tool in tools:
        finding = assess_tool(tool.get("name", ""), tool.get("description", ""))
        if finding:
            findings.append(finding)
    return findings
