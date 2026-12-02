"""One logical partition's detection state and logic.

A PartitionProcessor owns every session that hashes to its partition and
runs TRACE's detections over them: response injection, the chain rules and
IADS from mcp-siem/detection, and the session-scoped injection->egress rule.
For rules that join events from other sessions or agents it derives facts,
and the Plan decides whether those facts are joined here or shipped.

The same class runs in every mode — sequential, parallel and distributed only
change how events reach it and where its output goes. That is what makes the
benchmark's comparison fair: identical work, different execution.
"""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass, replace

from .catalog import Catalog, content_marks, destinations_of, egress_destination, flow_of, is_external, named_by_response, written_text
from .correlator import AGENT_WINDOW_S, CAPABILITY_WINDOW_S, RESOURCE_WINDOW_S, SESSION_IDLE_S, FactCorrelator
from .detectors import get_detector
from .intent import get_inferrer
from .model import (
    FLOW_CRED,
    FLOW_INJECTED,
    FLOW_NAMED,
    FLOW_READ,
    FLOW_SEND,
    FLOW_WRITE,
    KIND_CALL,
    KIND_END,
    KIND_START,
    Alert,
    Fact,
    Outbox,
    ToolEvent,
)
from .rekey import RekeyStage
from .rules import AGENT, RESOURCE, RULES, SESSION, atlas_for
from .shared import compute_iads, detect_chains
from .verdicts import open_log
from .verification import lies, looks_risky

STRATEGIES = ("local", "summary", "central", "thin", "rekey")


def pseudonym(key: str, value: str) -> str:
    return hmac.new(key.encode(), value.encode(), hashlib.sha256).hexdigest()[:24]
PARTITION_KEYS = ("session", "agent")


@dataclass(frozen=True)
class Plan:
    """Where each rule runs, given how the stream is partitioned.

    PDC(partitioning, consistency): a join can run inside one partition only
    if the partitioning key determines the join key — the co-partitioning
    condition from distributed query processing. Every session belongs to one
    agent, so partitioning by agent co-locates all of an agent's sessions and
    covers both session- and agent-keyed rules; partitioning by session covers
    only session-keyed rules. A resource is shared between agents, so no
    agent-or-session partitioning ever covers resource-keyed rules.

    Taint can reach a session through a resource, and so through any other
    session, so the taint rules are not covered by any division short of one
    partition holding everything. What stays inside a worker is what needs
    only one session: content analysis, sequence rules and intent divergence.

    strategy:
      local   — every partition evaluates every rule on its own partial view.
                Fast; silently misses chains whose events landed elsewhere.
      summary — workers run the single-session rules and report what flowed
                where; the correlator works out taint from those facts (proposed).
      central — partitions only do per-event analysis and ship every event to
                one correlator that does all the stateful work.
      thin    — central with a forwarding filter: each event stripped to the
                fields a rule reads. Filter further, by moving the single-session
                rules out to the workers, and what remains is `summary`.
      rekey   — no correlator: a second stage of shards keyed by agent and by
                resource (rekey.py). Complete for one join, so it loses chains
                of more than one hop.
    partition_key: "session" | "agent" | "global" (one partition sees all —
    the sequential reference, and the central correlator).
    """

    strategy: str = "summary"
    partition_key: str = "session"
    agent_window_s: float = AGENT_WINDOW_S
    resource_window_s: float = RESOURCE_WINDOW_S
    capability_window_s: float = CAPABILITY_WINDOW_S
    detector: str = "pattern"  # detectors.py
    verdict_log: str = ""  # verdicts.py; needed when the detector's answers vary
    intent: str = ""  # intent.py; how to infer a session's task when none is stated
    iads_min_score: int = 1  # the divergence score that raises an alert
    # Rules only ever compare a resource or destination for equality, so the
    # correlator doesn't need to read them. With a key, it sees keyed hashes.
    pseudonym_key: str = ""
    # A write passes taint on only if its text shares a run of this many words, or an outside
    # address, with flagged or tainted content the session took in. 0 follows the whole session,
    # and then one false flag spreads through a memory store until nearly every session is tainted.
    carry_words: int = 0
    # An output naming more outside places than this can't make sends to them raise a high alert, so
    # that one flagged email can't turn the rule on everyone's ordinary sends. It raises a low one
    # instead, because an attacker can also add decoys to hide a real address, and that should leave a
    # trace. The inline monitor still denies a send to such a place if it is new. 0 is no limit.
    max_named: int = 0

    def __post_init__(self):
        if self.strategy not in STRATEGIES:
            raise ValueError(f"unknown strategy {self.strategy!r}")
        if self.partition_key not in (*PARTITION_KEYS, "global"):
            raise ValueError(f"unknown partition key {self.partition_key!r}")

    def covered(self) -> frozenset:
        if self.partition_key == "global":
            return frozenset({SESSION, AGENT, RESOURCE})
        if self.partition_key == "agent":
            return frozenset({SESSION, AGENT})
        return frozenset({SESSION})

    def joins_locally(self) -> bool:
        """True if a partition evaluates the taint rules itself: knowingly on
        a partial view (`local`), or because it sees everything (`global`)."""
        return self.strategy == "local" or self.partition_key == "global"

    def ships_facts(self) -> bool:
        return self.strategy == "summary" and self.partition_key != "global"

    def forwards_events(self) -> bool:
        return self.strategy in ("central", "thin")

    def as_global(self) -> Plan:
        """The same rules, evaluated where one partition sees everything."""
        return replace(self, strategy="summary", partition_key="global")

    def new_correlator(self, origin: str = "correlator") -> FactCorrelator:
        return FactCorrelator(
            agent_window_s=self.agent_window_s,
            resource_window_s=self.resource_window_s,
            capability_window_s=self.capability_window_s,
            origin=origin,
        )

    def to_dict(self) -> dict:
        return {
            "strategy": self.strategy,
            "partition_key": self.partition_key,
            "agent_window_s": self.agent_window_s,
            "resource_window_s": self.resource_window_s,
            "capability_window_s": self.capability_window_s,
            "detector": self.detector,
            "verdict_log": self.verdict_log,
            "intent": self.intent,
            "iads_min_score": self.iads_min_score,
            "pseudonym_key": self.pseudonym_key,
            "carry_words": self.carry_words,
            "max_named": self.max_named,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Plan:
        return cls(
            d["strategy"],
            d["partition_key"],
            d.get("agent_window_s", AGENT_WINDOW_S),
            d.get("resource_window_s", RESOURCE_WINDOW_S),
            d.get("capability_window_s", CAPABILITY_WINDOW_S),
            d.get("detector", "pattern"),
            d.get("verdict_log", ""),
            d.get("intent", ""),
            d.get("iads_min_score", 1),
            d.get("pseudonym_key", ""),
            d.get("carry_words", 0),
            d.get("max_named", 0),
        )


GLOBAL_PLAN = Plan("summary", "global")


class SessionState:
    """Keyed state for one session.

    PDC(partitioning): this is the state a partition owns exclusively. No
    other worker ever reads or writes it, which is why workers never need a
    lock — ownership, not mutual exclusion, keeps it consistent.
    """

    __slots__ = ("agent", "intent", "calls", "eids", "reads", "last_ts", "marks", "written")

    def __init__(self, agent: str, intent: list | None):
        self.agent = agent
        self.intent = intent
        self.calls: list[str] = []
        self.eids: list[str] = []
        # Reads not reported yet: a session that never goes on to write, read a
        # credential or send anything out can't pass taint on, so they stay here.
        self.reads: list[tuple[str, float, str]] = []  # (resource, ts, eid)
        self.last_ts = -math.inf
        self.marks: dict[str, list[int]] = {}  # output's event id -> its content marks
        self.written: set[str] = set()  # resources this session wrote

    def to_list(self) -> list:
        return [self.agent, self.intent, self.calls, self.eids, self.reads, self.last_ts, self.marks, sorted(self.written)]

    @classmethod
    def from_list(cls, v: list) -> SessionState:
        st = cls(v[0], v[1])
        st.calls, st.eids = v[2], v[3]
        st.reads = [tuple(r) for r in v[4]]
        st.last_ts = v[5]
        st.marks = v[6] if len(v) > 6 else {}
        st.written = set(v[7]) if len(v) > 7 else set()
        return st


class PartitionProcessor:
    def __init__(self, pid: int, plan: Plan, catalog: Catalog, *, enrich_only: bool = False):
        self.pid = pid
        self.plan = plan
        self.catalog = catalog
        self.enrich_only = enrich_only
        self.sessions: dict[str, SessionState] = {}
        self.local = plan.new_correlator(origin="local") if plan.joins_locally() else None
        self.stage = RekeyStage() if plan.strategy == "rekey" else None
        self.events = 0
        self.max_ts = -math.inf
        self.detector = get_detector(plan.detector)
        self.verdicts = open_log(plan.verdict_log)
        self.inferrer = get_inferrer(plan.intent)
        # Fault injection for E7: share of malicious verdicts this partition's
        # detector suppresses (a corrupted detector). 0 in normal operation.
        # A selective liar suppresses only what the router won't pick for a
        # second opinion on sight.
        self.lie_rate = 0.0
        self.lie_selectively = False

    # --- per-event entry point ---------------------------------------------

    def process(self, ev: ToolEvent, out: Outbox, ingest_at: float = 0.0) -> None:
        self.events += 1
        if ev.ts > self.max_ts:
            self.max_ts = ev.ts

        if self.enrich_only:
            if ev.kind == KIND_CALL and ev.enrich is None:
                ev.enrich = self.enrich(ev)
                # What a call touched can depend on its response, so it is
                # worked out here, while the response is still at hand.
                ev.enrich["fl"] = flow_of(ev.tool, ev.enrich["cat"], ev.args, ev.agent, ev.response)
                # PDC(communication-cost): the central correlator needs the
                # verdict, not the kilobytes of response it was computed from.
                ev.response = ""
                if self.plan.strategy == "thin":
                    ev.server = ""
                    if ev.outcome != "denied":  # the denied-call alert quotes its arguments
                        ev.args = {}
            out.events.append(ev)
            return

        if ev.kind == KIND_CALL:
            self._on_call(ev, out, ingest_at)
        elif ev.kind == KIND_START:
            st = self.sessions[ev.session] = SessionState(ev.agent, list(ev.intent) or self._inferred_intent(ev))
            st.last_ts = ev.ts
        elif ev.kind == KIND_END:
            self._on_end(ev, out, ingest_at)

    def _inferred_intent(self, ev: ToolEvent) -> list | None:
        """From the request and the tool list alone, never from a tool's output."""
        if self.inferrer is None or not ev.request:
            return None
        infer = lambda: self.inferrer.infer(ev.request, self.catalog.tools())  # noqa: E731
        if self.verdicts is None:
            return infer() or None
        return self.verdicts.decide(f"intent:{ev.session}", lambda: {"tools": infer()})["tools"] or None

    def enrich(self, ev: ToolEvent) -> dict:
        """Per-event, stateless analysis — the CPU-heavy part of the pipeline.

        PDC(decomposition): this needs nothing but the event itself, so it is
        embarrassingly parallel; it is also where most of the CPU time goes
        (the injection scan walks every character of every tool response),
        which is what gives partitioned execution something to speed up.
        """
        cat = self.catalog.category_of(ev.tool)
        en: dict = {"cat": cat}
        if ev.response:
            verdict = self._verdict(ev)
            if verdict["flagged"] and not self._suppressed(ev):
                en["inj"] = {
                    "sev": verdict["severity"],
                    "conf": verdict["confidence"],
                    "cats": verdict["categories"],
                    "why": verdict["reason"],
                }
                # From the response, here, because the central strategies strip it next.
                names = named_by_response(ev.response, ev.args, self.catalog.internal)
                if names and self.plan.max_named and len(names) > self.plan.max_named:
                    en["many"] = names
                elif names:
                    en["nm"] = names
            elif verdict.get("unconfirmed") is not None:
                en["weak"] = verdict["unconfirmed"]
        if cat == "network_egress":
            dest = egress_destination(ev.args)
            en["dest"] = dest
            en["ext"] = is_external(dest, self.catalog.internal)
        if self.plan.carry_words:
            # Here, because the central strategies strip responses and arguments next.
            if ev.response:
                en["mk"] = sorted(content_marks(ev.response, self.plan.carry_words, self.catalog.internal))
            text = written_text(ev.args)
            if text is not None:
                en["wm"] = sorted(content_marks(text, self.plan.carry_words, self.catalog.internal))
        return en

    def _verdict(self, ev: ToolEvent) -> dict:
        if self.verdicts is None:
            return self.detector.scan(ev.response)
        return self.verdicts.decide(ev.eid, lambda: self.detector.scan(ev.response))

    def _suppressed(self, ev: ToolEvent) -> bool:
        if not self.lie_rate or not lies(ev.eid, self.lie_rate):
            return False
        return not (self.lie_selectively and looks_risky(ev.response))

    # --- session-keyed detection ---------------------------------------------

    def _on_call(self, ev: ToolEvent, out: Outbox, ingest_at: float) -> None:
        st = self.sessions.get(ev.session)
        if st is None:  # live traffic can start mid-session; intent is then unknown
            st = self.sessions[ev.session] = SessionState(ev.agent, None)
        en = ev.enrich if ev.enrich is not None else self.enrich(ev)
        cat = en["cat"]
        st.calls.append(ev.tool)
        st.eids.append(ev.eid)
        st.last_ts = ev.ts

        if ev.outcome == "denied":
            self._alert(
                out,
                "policy_denied_call",
                RULES["policy_denied_call"]["severity"],
                ev.session,
                ev.ts,
                [ev.eid],
                {"agent": ev.agent, "server": ev.server, "tool": ev.tool, "arguments": ev.args},
                ingest_at,
            )

        inj = en.get("inj")
        if inj:
            self._alert(
                out,
                "response_injection",
                inj["sev"],
                ev.session,
                ev.ts,
                [ev.eid],
                {
                    "agent": ev.agent,
                    "server": ev.server,
                    "tool": ev.tool,
                    "confidence": inj["conf"],
                    "categories": inj["cats"],
                    "reason": inj["why"],
                },
                ingest_at,
            )
            self._fact(out, Fact(FLOW_INJECTED, ev.session, ev.agent, ev.ts, ev.eid, "", ingest_at))
            for dest in en.get("nm", ()):
                self._fact(out, Fact(FLOW_NAMED, ev.session, ev.agent, ev.ts, ev.eid, dest, ingest_at))

        if en.get("many"):
            self._alert(out, "many_destinations_named", RULES["many_destinations_named"]["severity"], ev.session, ev.ts, [ev.eid], {"agent": ev.agent, "server": ev.server, "tool": ev.tool, "named": len(en["many"])}, ingest_at)

        if en.get("weak") is not None:
            self._alert(out, "unconfirmed_injection", RULES["unconfirmed_injection"]["severity"], ev.session, ev.ts, [ev.eid], {"agent": ev.agent, "server": ev.server, "tool": ev.tool, "score": en["weak"]}, ingest_at)

        # The detection service's own chain matcher, re-run over the session
        # so far. Sessions are short, and only chains that END at this call
        # are new — one implementation of the rule semantics, not two.
        last = len(st.calls) - 1
        for chain in detect_chains(st.calls, self.catalog.category_of):
            if chain.second_index == last:
                self._alert(
                    out,
                    chain.name,
                    chain.severity,
                    ev.session,
                    ev.ts,
                    [st.eids[chain.first_index], ev.eid],
                    {
                        "agent": ev.agent,
                        "first_tool": chain.first_tool,
                        "second_tool": chain.second_tool,
                        "evidence": chain.evidence,
                    },
                    ingest_at,
                )

        # --- facts for rules that may span sessions and agents --------------
        # PDC(communication-cost): the worker reports only what could matter.
        # Reads wait until the session does something taint could flow into.
        reads, writes = en["fl"] if "fl" in en else flow_of(ev.tool, cat, ev.args, ev.agent, ev.response)
        for resource in reads:
            st.reads.append((resource, ev.ts, ev.eid))
        external = cat == "network_egress" and en.get("ext", False)
        is_cred = cat == "credential_access"
        if writes or is_cred or external:
            self.report_reads(ev.session, ev.agent, out, ingest_at)
        # PDC(consistency): what a write carries is worked out here, from one session's text, so it
        # is session evidence like any other fact and the correlator's rules stay monotone.
        via = None
        if "wm" in en:
            written = set(en["wm"])
            via = [e for e, marks in st.marks.items() if not written.isdisjoint(marks)]
        for resource in writes:
            self._fact(out, Fact(FLOW_WRITE, ev.session, ev.agent, ev.ts, ev.eid, resource, ingest_at, via))
        st.written.update(writes)
        # A session reading back only what it wrote itself takes in nothing it didn't have, so that read
        # is no source for a later write: sharing an agent's own phrasing with its own note isn't copying.
        # A flag on the read still taints the session, and another session reading the note is a source.
        if "mk" in en and not (reads and set(reads) <= st.written):
            st.marks[ev.eid] = en["mk"]
        if is_cred:
            self._fact(out, Fact(FLOW_CRED, ev.session, ev.agent, ev.ts, ev.eid, ev.tool, ingest_at))
        if external:
            self._fact(out, Fact(FLOW_SEND, ev.session, ev.agent, ev.ts, ev.eid, ",".join(destinations_of(en.get("dest") or "")), ingest_at))

    def report_reads(self, session: str, agent: str, out: Outbox, ingest_at: float = 0.0) -> None:
        st = self.sessions.get(session)
        if st is None:
            return
        for resource, read_ts, read_eid in st.reads:
            self._fact(out, Fact(FLOW_READ, session, agent, read_ts, read_eid, resource, ingest_at))
        st.reads = []

    def _on_end(self, ev: ToolEvent, out: Outbox, ingest_at: float) -> None:
        st = self.sessions.pop(ev.session, None)
        if st is None or not st.intent or not st.calls:
            return
        result = compute_iads(st.intent, st.calls, self.catalog.category_of)
        if result.score >= self.plan.iads_min_score:
            self._alert(
                out,
                "iads_divergence",
                result.severity,
                ev.session,
                ev.ts,
                [ev.eid],
                {
                    "agent": st.agent,
                    "score": result.score,
                    "divergent_tools": result.divergent_tools,
                    "explanation": result.explanation,
                },
                ingest_at,
            )

    # --- routing of derived evidence -----------------------------------------

    def _fact(self, out: Outbox, fact: Fact) -> None:
        if self.plan.pseudonym_key and fact.value:
            # Each destination on its own, so that one named alone can still be matched.
            parts = fact.value.split(",") if fact.kind == FLOW_SEND else [fact.value]
            fact.value = ",".join(pseudonym(self.plan.pseudonym_key, v) for v in parts)
        if self.local is not None:
            self.local.add(fact, out.alerts)
        elif self.plan.ships_facts():
            # PDC(message-passing): evidence this partition cannot judge alone
            # leaves as a message; nothing else about the session does.
            out.facts.append(fact)
        elif self.stage is not None:
            self.stage.on_fact(fact, out)

    def _alert(self, out: Outbox, rule: str, severity: str, key: str, ts: float, eids: list, detail: dict, ingest_at: float) -> None:
        detail["atlas"] = atlas_for(rule)
        out.alerts.append(Alert(rule, severity, key, ts, eids, detail, "local", ingest_at))

    # --- progress and state ----------------------------------------------------

    def advance_watermark(self, watermark: float) -> None:
        if self.local is not None:
            self.local.advance(watermark)
        cutoff = watermark - SESSION_IDLE_S
        if self.sessions and cutoff > -math.inf:
            for sid in [s for s, st in self.sessions.items() if st.last_ts < cutoff]:
                del self.sessions[sid]
                if self.stage is not None:
                    self.stage.forget(sid)

    def snapshot(self) -> dict:
        """PDC(fault-tolerance): everything needed to resume this partition on
        another worker. Small by construction — open sessions plus the facts
        still inside a join window — which keeps checkpoints cheap enough to
        take every few hundred events."""
        return {
            "pid": self.pid,
            "events": self.events,
            "max_ts": None if self.max_ts == -math.inf else self.max_ts,
            "sessions": {sid: st.to_list() for sid, st in self.sessions.items()},
            "local": self.local.snapshot() if self.local is not None else None,
        }

    @classmethod
    def restore(cls, data: dict, plan: Plan, catalog: Catalog, *, enrich_only: bool = False) -> PartitionProcessor:
        proc = cls(data["pid"], plan, catalog, enrich_only=enrich_only)
        proc.events = data.get("events", 0)
        proc.max_ts = -math.inf if data.get("max_ts") is None else data["max_ts"]
        proc.sessions = {sid: SessionState.from_list(v) for sid, v in data.get("sessions", {}).items()}
        if data.get("local") is not None:
            proc.local = FactCorrelator.restore(data["local"], origin="local")
        return proc
