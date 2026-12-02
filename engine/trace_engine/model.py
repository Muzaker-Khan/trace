"""Wire model: tool-call events in, facts and alerts out.

Everything that crosses a process or network boundary goes through
`to_wire`/`from_wire` and `dumps`/`loads`, so the byte counts the benchmark
reports as communication cost are the real bytes on the wire in every mode.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

KIND_START = "start"
KIND_CALL = "call"
KIND_END = "end"

# Facts: compact statements of what flowed where, for rules whose evidence may
# live in OTHER partitions. A worker reports them without judging them: whether
# a session is tainted can depend on sessions it has never seen, so that is the
# correlator's job (correlator.py).
FLOW_INJECTED = "inj"  # a detector flagged content this session took in
FLOW_READ = "rd"  # the session read a shared resource (value: resource)
FLOW_WRITE = "wr"  # the session wrote a shared resource (value: resource)
FLOW_CRED = "cr"  # the session read a credential (value: tool)
FLOW_SEND = "tx"  # the session sent data outside the internal domains (value: destinations)
FLOW_NAMED = "nm"  # flagged content named an outside destination (value: destination)


def dumps(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def loads(data: bytes | str):
    return json.loads(data)


def stable_id(kind: str, eids) -> str:
    """Deterministic identity from what something is and which events made it.

    PDC(consistency): the same alert or fact derived twice — by a replay after
    a worker crash, or by two partitions seeing the same evidence — gets the
    same id, so sinks can drop the duplicate. That turns at-least-once
    delivery into an exactly-once *effect* without distributed transactions.
    """
    h = hashlib.blake2b(digest_size=8)
    h.update(kind.encode())
    for e in sorted(eids):
        h.update(b"|")
        h.update(e.encode())
    return h.hexdigest()


@dataclass(slots=True)
class ToolEvent:
    """One MCP tool-call telemetry record (OCSF API Activity 6003-shaped
    upstream; trimmed here to what correlation needs)."""

    eid: str
    ts: float  # event time, seconds
    agent: str
    session: str
    kind: str = KIND_CALL
    server: str = ""
    tool: str = ""
    args: dict = field(default_factory=dict)
    ok: bool = True
    response: str = ""
    intent: list = field(default_factory=list)  # stated intent tools, on KIND_START
    request: str = ""  # the user's request, on KIND_START, when intent has to be inferred
    # Per-event analysis result, attached by a worker in the `central`
    # strategy so the central correlator doesn't redo the expensive part.
    enrich: dict | None = None
    # The gateway's verdict on the call, when the event comes from its audit
    # log: "success" | "denied" (Cedar policy) | "failure". Empty = unknown.
    outcome: str = ""

    def to_wire(self) -> dict:
        d = {"id": self.eid, "ts": self.ts, "a": self.agent, "s": self.session, "k": self.kind}
        if self.server:
            d["sv"] = self.server
        if self.tool:
            d["t"] = self.tool
        if self.args:
            d["ar"] = self.args
        if not self.ok:
            d["ok"] = False
        if self.response:
            d["r"] = self.response
        if self.intent:
            d["in"] = self.intent
        if self.request:
            d["rq"] = self.request
        if self.enrich is not None:
            d["en"] = self.enrich
        if self.outcome:
            d["out"] = self.outcome
        return d

    @classmethod
    def from_wire(cls, d: dict) -> ToolEvent:
        return cls(
            eid=d["id"],
            ts=d["ts"],
            agent=d["a"],
            session=d["s"],
            kind=d.get("k", KIND_CALL),
            server=d.get("sv", ""),
            tool=d.get("t", ""),
            args=d.get("ar") or {},
            ok=d.get("ok", True),
            response=d.get("r", ""),
            intent=d.get("in") or [],
            request=d.get("rq", ""),
            enrich=d.get("en"),
            outcome=d.get("out", ""),
        )


@dataclass(slots=True)
class Fact:
    kind: str
    session: str
    agent: str
    ts: float  # event time the fact is about (drives windows and eviction)
    eid: str
    value: str = ""  # resource, tool or destination, depending on kind
    ingest_at: float = 0.0  # wall clock its source event entered the pipeline
    # On a write whose text is known: the session's earlier outputs that text shares content
    # with. None means the text isn't known, and the write follows the session's taint.
    via: list | None = None

    @property
    def fid(self) -> str:
        return stable_id(self.kind, [self.eid, self.value])

    def to_wire(self) -> list:
        # A list, not a dict: facts are the traffic this design exists to
        # keep small. The batch's ingest time travels once, on the message.
        wire = [self.kind, self.session, self.agent, self.ts, self.eid, self.value]
        return wire if self.via is None else [*wire, self.via]

    @classmethod
    def from_wire(cls, w: list, ingest_at: float = 0.0) -> Fact:
        return cls(w[0], w[1], w[2], w[3], w[4], w[5], ingest_at, w[6] if len(w) > 6 else None)


@dataclass(slots=True)
class Alert:
    rule: str
    severity: str
    key: str  # what the alert is about: session, agent or resource
    ts: float  # event time of the event that completed the detection
    eids: list
    detail: dict = field(default_factory=dict)
    origin: str = "local"  # local (partition worker) | correlator
    ingest_at: float = 0.0
    sink_at: float = 0.0  # wall clock the alert reached the sink

    @property
    def aid(self) -> str:
        return stable_id(self.rule, self.eids)

    def to_wire(self) -> dict:
        return {
            "id": self.aid,
            "rule": self.rule,
            "sev": self.severity,
            "key": self.key,
            "ts": self.ts,
            "e": self.eids,
            "d": self.detail,
            "o": self.origin,
            "i": self.ingest_at,
            "sk": self.sink_at,
        }

    @classmethod
    def from_wire(cls, d: dict) -> Alert:
        return cls(
            rule=d["rule"],
            severity=d["sev"],
            key=d["key"],
            ts=d["ts"],
            eids=d["e"],
            detail=d.get("d") or {},
            origin=d.get("o", "local"),
            ingest_at=d.get("i", 0.0),
            sink_at=d.get("sk", 0.0),
        )


@dataclass(slots=True)
class Outbox:
    """What processing one batch produced, before it is shipped downstream."""

    alerts: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    events: list = field(default_factory=list)  # enriched events (central and thin strategies)
    keyed: list = field(default_factory=list)  # (join key, record) for stage two (rekey strategy)

    def empty(self) -> bool:
        return not (self.alerts or self.facts or self.events or self.keyed)
