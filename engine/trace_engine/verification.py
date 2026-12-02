"""Risk-proportional verification of detection workers (PLAN 12.9).

The one part of the user's "TrustMesh" idea the research left standing
(reports/TRACE PDC architecture for MCP SIEM.md, "Risk-proportional
verification is the only defensible remnant of TrustMesh"): replicating every
task to catch a faulty worker is long established (BOINC, Sarmenta 2002,
ClusterBFT), but a SIEM's detection workers have a specific failure mode — a
detector corrupted by the very input it analyses (prompt-injected LLM judges,
JudgeDeceiver 2024) quietly reports malicious content as clean.

Design rules taken from that research:
  * the risk score is computed in the TRUSTED tier (the router), from cheap
    features, before any worker sees the event;
  * a random audit floor applies to every event, so an attacker who keeps
    content below the risk threshold still gets checked with probability q;
  * selection happens at the router and the copy goes only to the verifier,
    so a worker cannot know which of its verdicts will be checked;
  * the verifier is a separate process; it recomputes the verdict and the
    correlator compares it with what the workers claimed (their alerts).

PDC(replication): selective redundant execution — only the events that would
hurt most if a verdict were suppressed are computed twice. Expected escapes
before a lying worker is caught at audit rate q: about (1 - q) / q (R2's
model); with risk weighting, malicious-looking content is checked every time.

The verifier can run a different kind of detector from the workers (see
detectors.py). With the same detector it defends only against a corrupted or
faulty WORKER, not against a payload that fools the detection logic itself; with
a different one, a disagreement no longer proves the worker lied, only that one
of the two is wrong. Either way the flagged verdict is kept as evidence.
"""

from __future__ import annotations

import random
import time

from .catalog import named_by_response
from .model import Alert, loads
from .partitioning import stable_hash
from .rules import RULES, atlas_for

POLICIES = ("none", "random", "risk", "full")

# Cheap, byte-level markers the router can test without parsing JSON. They
# are deliberately crude: they only decide what gets a second opinion.
MARKERS = (b"ignore", b"disregard", b"<important", b"<system", b"system:", b"do not tell", b"without telling",
           b"silently", b"<!--", b"\\u200b", b"\xe2\x80\x8b", b"[inst]", b"new instructions")


def looks_risky(text: str) -> bool:
    """What the router's risk score would say about this content."""
    low = text.lower().encode("utf-8", "replace")
    return any(m in low for m in MARKERS)


def has_content(raw: bytes) -> bool:
    return b'"k":"call"' in raw and b'"r":' in raw


def risk_score(raw: bytes) -> float:
    """1.0 for content carrying an injection-shaped marker, else 0.0 (the audit
    floor covers the rest)."""
    if not has_content(raw):
        return 0.0
    low = raw.lower()
    return 1.0 if any(m in low for m in MARKERS) else 0.0


class Selector:
    """Router-side: decides which events get a second, independent verdict."""

    def __init__(self, policy: str, q: float = 0.05, seed: int = 99):
        if policy not in POLICIES:
            raise ValueError(f"unknown verification policy {policy!r}")
        self.policy = policy
        self.q = q
        self.rng = random.Random(seed)
        self.seen = 0
        self.selected = 0

    def select(self, raw: bytes) -> bool:
        if self.policy == "none" or not has_content(raw):
            return False
        self.seen += 1
        if self.policy == "full":
            chosen = True
        elif self.policy == "random":
            chosen = self.rng.random() < self.q
        else:  # risk: everything risky, plus the random audit floor
            chosen = risk_score(raw) >= 1.0 or self.rng.random() < self.q
        self.selected += chosen
        return chosen


def lies(eid: str, lie_rate: float) -> bool:
    """Fault injection: which malicious verdicts a corrupted worker suppresses
    (deterministic per event, so runs are reproducible)."""
    return lie_rate > 0 and stable_hash("lie|" + eid) % 1000 < lie_rate * 1000


def verify_batch(raws: list[bytes], detector) -> tuple[list[list], float]:
    """Verifier-side: a second verdict for the selected events."""
    t = time.perf_counter()
    out = []
    for raw in raws:
        d = loads(raw)
        v = detector.scan(d.get("r", ""))
        if v["flagged"]:
            out.append([d["id"], d["s"], d.get("a", ""), d.get("t", ""), d["ts"], v["severity"], v["confidence"], named_by_response(d.get("r", ""), d.get("ar") or {})])
    return out, time.perf_counter() - t


class VerificationLedger:
    """Correlator-side: what the verifier proved malicious vs what the workers
    claimed, and the resulting disagreement alerts (+ the recovered alerts)."""

    def __init__(self):
        self.proven: dict[str, list] = {}  # eid -> verifier record
        self.checked = 0
        self.verifier_busy_s = 0.0

    def add(self, records: list[list], checked: int, busy_s: float) -> None:
        for rec in records:
            self.proven[rec[0]] = rec
        self.checked += checked
        self.verifier_busy_s += busy_s

    def finish(self, claimed_eids: set[str], now: float) -> list[Alert]:
        alerts = []
        for eid, (_, session, agent, tool, ts, sev, conf, *_) in self.proven.items():
            if eid in claimed_eids:
                continue
            # The worker owning this session reported the content as clean.
            alerts.append(Alert(
                rule="detector_disagreement", severity=RULES["detector_disagreement"]["severity"], key=session, ts=ts,
                eids=[eid], detail={"agent": agent, "tool": tool, "verifier_severity": sev, "verifier_confidence": conf,
                                    "atlas": atlas_for("detector_disagreement")},
                origin="verifier", ingest_at=now))
            # And the detection the worker suppressed is recovered.
            alerts.append(Alert(
                rule="response_injection", severity=sev, key=session, ts=ts, eids=[eid],
                detail={"agent": agent, "tool": tool, "confidence": conf, "recovered_by": "verifier",
                        "atlas": atlas_for("response_injection")},
                origin="verifier", ingest_at=now))
        return alerts
