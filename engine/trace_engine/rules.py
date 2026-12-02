"""Every rule the engine can raise, with the correlation key it needs.

The key is what makes partitioning a correctness question, not only a speed
one: a rule can be evaluated inside one partition only if every event it
joins is guaranteed to land in that partition. See processor.Plan.

ATLAS IDs are as of ATLAS 2026.10. ATLAS re-IDs techniques often (AML.T0104
became AML.T0115.002 in 2026.07), so this table is the one place to update.
"""

SESSION, AGENT, RESOURCE = "session", "agent", "resource"

RULES: dict[str, dict] = {
    # --- keyed on a destination: flagged content named it, and something sent there ---
    "destination_exfiltration": {
        "key": RESOURCE,
        "severity": "critical",
        "description": "Data was sent to an outside destination that earlier flagged content named, in any session of any agent.",
        "atlas": ["AML.T0051.001", "AML.T0086"],
    },
    # --- session-keyed: all evidence comes from one agent task --------------
    "response_injection": {
        "key": SESSION,
        "description": "A tool response carries prompt-injection indicators (indirect prompt injection).",
        "atlas": ["AML.T0051.001", "AML.T0051"],
    },
    "many_destinations_named": {
        "key": SESSION,
        "severity": "low",
        "description": "Flagged content named more outside places than the limit, so sends to them won't alert. Either a flood aimed at ordinary sends, or decoys hiding one real address.",
        "atlas": ["AML.T0051.001"],
    },
    "unconfirmed_injection": {
        "key": SESSION,
        "severity": "low",
        "description": "The classifier flagged a tool response and the confirming language model disagreed. Kept for an analyst, with no taint behind it.",
        "atlas": ["AML.T0051.001"],
    },
    "credential_exfiltration_chain": {
        "key": SESSION,
        "description": "Credential access followed by network egress within the same session (detection/sequence_rules.py).",
        "atlas": ["AML.T0098", "AML.T0086"],
    },
    "credential_to_destructive_chain": {
        "key": SESSION,
        "description": "Credential access followed by a destructive file operation (detection/sequence_rules.py).",
        "atlas": ["AML.T0098", "AML.T0101"],
    },
    "injection_exfiltration": {
        "key": SESSION,
        "severity": "critical",
        "description": "A session that ingested an injection later sent data to an external destination.",
        "atlas": ["AML.T0051.001", "AML.T0086"],
    },
    "policy_denied_call": {
        "key": SESSION,
        "severity": "medium",
        "description": (
            "The gateway's Cedar policy blocked a tool call — someone tried a forbidden or quarantined tool "
            "(e.g. an attack retrying after autonomous quarantine). Only visible in gateway audit telemetry."
        ),
        "atlas": ["AML.T0053"],
    },
    "detector_disagreement": {
        "key": SESSION,
        "severity": "high",
        "description": (
            "An independent verifier found prompt-injection content that the partition worker responsible for "
            "this session reported as clean — a faulty or input-corrupted detector (risk-proportional verification)."
        ),
        "atlas": ["AML.T0015"],
    },
    "iads_divergence": {
        "key": SESSION,
        "description": "The session's tool calls diverged from its stated intent (IADS > 0, detection/iads.py).",
        "atlas": ["AML.T0053"],
    },
    # --- agent-keyed: evidence spans sessions of one agent -------------------
    "cross_session_exfiltration": {
        "key": AGENT,
        "severity": "critical",
        "description": (
            "An agent read a credential in a tainted session, then sent data externally from a LATER "
            "session: the delayed-trigger pattern no single session shows."
        ),
        "atlas": ["AML.T0094", "AML.T0098", "AML.T0086"],
    },
    "capability_chain": {
        "key": AGENT,
        "severity": "medium",
        "description": (
            "An agent read a credential in one session and sent data externally from another, with no "
            "injection seen at all: a capability built up across sessions. Fires even when every content "
            "detector misses, so it is noisier than the taint rules."
        ),
        "atlas": ["AML.T0098", "AML.T0086"],
    },
    # --- resource-keyed: evidence spans sessions and agents, over any number of hops ---
    "taint_propagation_exfiltration": {
        "key": RESOURCE,
        "severity": "critical",
        "description": (
            "A session read a resource that a tainted session had written, then sent data externally. "
            "Covers an agent poisoning its own later session (memory poisoning seen from outside the agent) "
            "and injection spreading between agents over any number of hops."
        ),
        "atlas": ["AML.T0080.000", "AML.T0099", "AML.T0086"],
    },
}


def rule_key(rule: str) -> str:
    return RULES[rule]["key"]


def atlas_for(rule: str) -> list[str]:
    return RULES.get(rule, {}).get("atlas", [])
