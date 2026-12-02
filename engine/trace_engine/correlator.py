"""Cross-session and cross-agent correlation, as a monotone fixed point.

Workers report what flowed where in compact facts; this class works out which
sessions and resources are tainted and raises the alerts that follow. Written
as rules over those facts (t0 < t means "earlier in event time"):

    tainted(S, t)     :- injected(S, t).
    tainted(S, t)     :- read(S, R, t), tainted_res(R, t0), t0 < t <= t0 + W_res.
    tainted_res(R, t) :- write(S, R, t), tainted(S, t0), t0 < t.

    injection_exfiltration(send)         :- send(S, t), injected(S, t0), t0 < t.
    taint_propagation_exfiltration(send) :- send(S, t), read(S, R, t1), tainted_res(R, t0), t0 < t1 < t.
    cross_session_exfiltration(c, send)  :- cred(S1, A, c), tainted(S1, t0), t0 < c, send(S2, A, t),
                                            S1 != S2, c < t <= c + W_agent.
    capability_chain(c, send)            :- cred(S1, A, c), send(S2, A, t), S1 != S2, c < t <= c + W_cap.
    destination_exfiltration(send)       :- send(S, D, t), named(D, t0), t0 < t <= t0 + W_res.

With the carry rule on, a write whose text is known no longer follows its session's taint. It
passes taint on only if its text shares content with an output that was itself flagged or tainted:

    tainted_res(R, t) :- write(S, R, t), carries(S, R, t, e), injected(S, e, t_e).
    tainted_res(R, t) :- write(S, R, t), carries(S, R, t, e), read(S, R', t_e, e),
                         tainted_res(R', t0), t0 < t_e <= t0 + W_res.

A worker works out carries() from one session's text, so it is session evidence like any other
fact, and the rules stay positive. Without it, taint feeds itself: a tainted session stores a
note, the next session recalls it and is tainted, and no retention window ever runs out.

The last rule needs no path between the two events at all: flagged content named a
destination, and something later sent there. So it still works when the link is a
recall that no tool call shows, and across every agent the monitor watches.

PDC(consistency): none of these rules uses negation or aggregation, so the
program is monotone: more facts can only add conclusions, never retract one.
By the CALM theorem (Hellerstein & Alvaro, CACM 2020) a monotone program
reaches the same result under any delivery order, with no coordination. Alert
ids depend only on the rule and the evidence named in the rule's head, never on
the path that proved it, so the alert SET is the fixed point itself. The chain
in an alert's detail is one valid proof; which one may vary with arrival order.

PDC(communication-cost): semi-join reduction (Bernstein & Chiu, 1981). A
partition never ships a fact that cannot take part in a match: only external
sends, credential reads, shared-resource writes, and reads by sessions that go
on to one of those.

PDC(synchronization): every step of a chain is strictly later than its cause,
and watermarks say that everything up to w has been delivered. So once
w > t, a fact at time t has its final status and can be dropped unless it is
itself tainted. State therefore follows the number of tainted items, not the
traffic, which is what makes long retention affordable.
"""

from __future__ import annotations

import math
from collections import defaultdict

from .model import (
    FLOW_CRED,
    FLOW_INJECTED,
    FLOW_NAMED,
    FLOW_READ,
    FLOW_SEND,
    FLOW_WRITE,
    Alert,
    Fact,
)
from .rules import RULES, atlas_for

# Event-time windows, in seconds. Plan can override them.
AGENT_WINDOW_S = 900.0  # credential read in a tainted session -> send from another session of that agent
RESOURCE_WINDOW_S = 1800.0  # tainted write -> a later read that inherits the taint
CAPABILITY_WINDOW_S = 900.0  # any credential read -> send from another session (no taint needed)

# A session silent this long (event time) is gone. Must match how long workers
# keep a session's unflushed reads, because those arrive with its next write,
# credential read or send, which can be this much later than the read itself.
SESSION_IDLE_S = 3600.0

INF = math.inf


def _wire_time(t: float):
    return None if t == INF else t


def _unwire_time(t) -> float:
    return INF if t is None else t


class _Session:
    __slots__ = ("agent", "direct", "direct_eid", "via", "via_chain", "writes", "creds", "sends", "last_ts", "sources")

    def __init__(self, agent: str):
        self.agent = agent
        self.direct = INF  # earliest injection seen directly in this session
        self.direct_eid = ""
        self.via = INF  # earliest read of a tainted resource
        self.via_chain: list[str] = []
        self.sources: dict[str, list[str]] = {}  # an output that was flagged or tainted -> its proof
        # Sinks whose taint status is not yet final, as (t, eid, value); writes add what they carry.
        self.writes: list[tuple] = []
        self.creds: list[tuple] = []
        self.sends: list[tuple] = []
        self.last_ts = -INF

    @property
    def tau(self) -> float:
        return min(self.direct, self.via)

    def chain(self) -> list[str]:
        return [self.direct_eid] if self.direct <= self.via else self.via_chain

    def idle(self) -> bool:
        return self.tau == INF and not (self.writes or self.creds or self.sends)


class FactCorrelator:
    def __init__(
        self,
        *,
        agent_window_s: float = AGENT_WINDOW_S,
        resource_window_s: float = RESOURCE_WINDOW_S,
        capability_window_s: float = CAPABILITY_WINDOW_S,
        origin: str = "correlator",
    ):
        self.agent_window_s = agent_window_s
        self.resource_window_s = resource_window_s
        self.capability_window_s = capability_window_s
        self.origin = origin
        self.sessions: dict[str, _Session] = {}
        self.res_taint: dict[str, list[tuple]] = defaultdict(list)  # R -> [(t, eid, session, chain)]
        self.readers: dict[str, list[tuple]] = defaultdict(list)  # R -> [(t, eid, session)]
        self.agent_sends: dict[str, list[tuple]] = defaultdict(list)  # A -> [(t, eid, session, value)]
        self.agent_creds: dict[str, list[tuple]] = defaultdict(list)  # A -> [(t, eid, session, value)]
        self.tainted_creds: dict[str, list[tuple]] = defaultdict(list)  # A -> [(t, eid, session, chain)]
        self.named: dict[str, list[tuple]] = defaultdict(list)  # D -> [(t, eid, session)]
        self.dest_sends: dict[str, list[tuple]] = defaultdict(list)  # D -> [(t, eid, session, agent)]
        self._seen: dict[str, float] = {}  # fact id -> event time
        self.watermark = -INF
        self.facts_in = 0
        self.duplicate_facts = 0
        self.peak_buffered = 0

    # --- questions an inline decision asks, which change nothing --------------------

    def session_tainted_at(self, session: str, t: float) -> bool:
        s = self.sessions.get(session)
        return s is not None and s.tau <= t

    def named_at(self, destination: str, t: float) -> bool:
        return any(r[0] <= t <= r[0] + self.resource_window_s for r in self.named.get(destination, ()))

    def resource_tainted_at(self, resource: str, t: float) -> bool:
        return any(w[0] <= t <= w[0] + self.resource_window_s for w in self.res_taint.get(resource, ()))

    # --- input -----------------------------------------------------------------

    def add(self, fact: Fact, alerts: list[Alert]) -> None:
        fid = fact.fid
        if fid in self._seen:
            # PDC(fault-tolerance): replay after a worker failure re-sends
            # facts. Set semantics make that harmless; this only saves work.
            self.duplicate_facts += 1
            return
        self.facts_in += 1
        if fact.ts >= self.watermark:
            self._seen[fid] = fact.ts

        s = self.sessions.get(fact.session)
        if s is None:
            s = self.sessions[fact.session] = _Session(fact.agent)
        if fact.ts > s.last_ts:
            s.last_ts = fact.ts

        kind = fact.kind
        if kind == FLOW_INJECTED:
            self._taint(fact.session, fact.ts, True, [fact.eid], fact.ingest_at, alerts)
        elif kind == FLOW_READ:
            self._on_read(fact, alerts)
        elif kind == FLOW_WRITE:
            self._on_write(fact, s, alerts)
        elif kind == FLOW_CRED:
            self._on_cred(fact, s, alerts)
        elif kind == FLOW_SEND:
            self._on_send(fact, s, alerts)
        elif kind == FLOW_NAMED:
            self._on_named(fact, alerts)
        else:
            raise ValueError(f"unknown fact kind {kind!r}")

    def _final(self, t: float) -> bool:
        """True if nothing can still change the status of a fact at time t."""
        return t < self.watermark

    def _on_read(self, fact: Fact, alerts: list[Alert]) -> None:
        resource, t = fact.value, fact.ts
        if not self._final(t):
            self.readers[resource].append((t, fact.eid, fact.session))
        for w in self.res_taint.get(resource, ()):
            if w[0] < t <= w[0] + self.resource_window_s:
                self._taint(fact.session, t, False, [*w[3], w[1], fact.eid], fact.ingest_at, alerts)

    def _on_write(self, fact: Fact, s: _Session, alerts: list[Alert]) -> None:
        if not self._final(fact.ts):
            s.writes.append((fact.ts, fact.eid, fact.value, fact.via))
        if fact.via is None:
            if s.tau < fact.ts:
                self._resource_tainted(fact.value, fact.ts, fact.eid, fact.session, s.chain(), fact.ingest_at, alerts)
            return
        for source in fact.via:
            if source in s.sources:
                self._resource_tainted(fact.value, fact.ts, fact.eid, fact.session, s.sources[source], fact.ingest_at, alerts)
                break

    def _on_cred(self, fact: Fact, s: _Session, alerts: list[Alert]) -> None:
        t, agent = fact.ts, fact.agent
        rec = (t, fact.eid, fact.session, fact.value)
        if not self._final(t):
            s.creds.append((t, fact.eid, fact.value))
        self.agent_creds[agent].append(rec)
        for send in self.agent_sends.get(agent, ()):
            self._capability(rec, send, agent, fact.ingest_at, alerts)
        if s.tau < t:
            self._cred_tainted(agent, t, fact.eid, fact.session, s.chain(), fact.ingest_at, alerts)

    def _on_send(self, fact: Fact, s: _Session, alerts: list[Alert]) -> None:
        t, agent = fact.ts, fact.agent
        send = (t, fact.eid, fact.session, fact.value)
        if not self._final(t):
            s.sends.append((t, fact.eid, fact.value))
            self.agent_sends[agent].append(send)
        if s.direct < t:
            self._exfil("injection_exfiltration", agent, fact.session, t, fact.eid, fact.value, [s.direct_eid], fact.ingest_at, alerts)
        if s.via < t:
            self._exfil("taint_propagation_exfiltration", agent, fact.session, t, fact.eid, fact.value, s.via_chain, fact.ingest_at, alerts)
        for cred in self.tainted_creds.get(agent, ()):
            self._cross_session(cred, send, agent, fact.ingest_at, alerts)
        for cred in self.agent_creds.get(agent, ()):
            self._capability(cred, send, agent, fact.ingest_at, alerts)
        for dest in fact.value.split(","):
            if not dest:
                continue
            rec = (t, fact.eid, fact.session, agent)
            if not self._final(t):
                self.dest_sends[dest].append(rec)
            for named in self.named.get(dest, ()):
                self._destination(named, rec, dest, fact.ingest_at, alerts)

    def _on_named(self, fact: Fact, alerts: list[Alert]) -> None:
        rec = (fact.ts, fact.eid, fact.session)
        self.named[fact.value].append(rec)
        for send in self.dest_sends.get(fact.value, ()):
            self._destination(rec, send, fact.value, fact.ingest_at, alerts)

    # --- the fixed point -------------------------------------------------------

    def _taint(self, session: str, t: float, direct: bool, chain: list[str], ingest: float, alerts: list[Alert]) -> None:
        """Record that a session became tainted at t, and carry the consequences
        forward. An explicit worklist, because a chain can cross many sessions."""
        work = [(session, t, direct, chain)]
        while work:
            sid, t, direct, chain = work.pop()
            s = self.sessions.get(sid)
            if s is None:
                continue
            # Before the check below: a later taint can't move the session's, but it can be
            # the one output that a note carries.
            source = chain[-1]
            if source not in s.sources:
                s.sources[source] = chain
                for ts, eid, resource, via in s.writes:
                    if via is not None and source in via:
                        work.extend(self._resource_tainted(resource, ts, eid, sid, chain, ingest, alerts, enqueue=True))
            before = s.tau
            old = s.direct if direct else s.via
            if t >= old:
                continue  # already known at least this early: nothing new follows
            if direct:
                s.direct, s.direct_eid = t, chain[-1]
            else:
                s.via, s.via_chain = t, chain

            # Sends that fall in the newly tainted interval now have this kind of proof.
            rule = "injection_exfiltration" if direct else "taint_propagation_exfiltration"
            for ts, eid, value in s.sends:
                if t < ts <= old:
                    self._exfil(rule, s.agent, sid, ts, eid, value, chain, ingest, alerts)

            # Writes and credential reads follow the session's earliest taint.
            after = s.tau
            if after < before:
                for ts, eid, resource, via in s.writes:
                    if via is None and after < ts <= before:
                        work.extend(self._resource_tainted(resource, ts, eid, sid, s.chain(), ingest, alerts, enqueue=True))
                for ts, eid, _value in s.creds:
                    if after < ts <= before:
                        self._cred_tainted(s.agent, ts, eid, sid, s.chain(), ingest, alerts)

    def _resource_tainted(self, resource: str, t: float, eid: str, session: str, chain: list[str], ingest: float, alerts: list[Alert], *, enqueue: bool = False) -> list[tuple]:
        taints = self.res_taint[resource]
        if any(w[1] == eid for w in taints):
            return []
        rec = (t, eid, session, chain)
        taints.append(rec)
        follow = [
            (reader, read_t, False, [*chain, eid, read_eid])
            for read_t, read_eid, reader in self.readers.get(resource, ())
            if t < read_t <= t + self.resource_window_s
        ]
        if enqueue:
            return follow
        for sid, read_t, direct, path in follow:
            self._taint(sid, read_t, direct, path, ingest, alerts)
        return []

    def _cred_tainted(self, agent: str, t: float, eid: str, session: str, chain: list[str], ingest: float, alerts: list[Alert]) -> None:
        taints = self.tainted_creds[agent]
        if any(c[1] == eid for c in taints):
            return
        cred = (t, eid, session, chain)
        taints.append(cred)
        for send in self.agent_sends.get(agent, ()):
            self._cross_session(cred, send, agent, ingest, alerts)

    # --- rule heads ------------------------------------------------------------

    def _cross_session(self, cred: tuple, send: tuple, agent: str, ingest: float, alerts: list[Alert]) -> None:
        if cred[2] == send[2] or not (cred[0] < send[0] <= cred[0] + self.agent_window_s):
            return
        alerts.append(self._alert("cross_session_exfiltration", agent, send[0], [cred[1], send[1]], ingest, {
            "agent": agent, "credential_session": cred[2], "send_session": send[2], "destination": send[3],
            "chain": cred[3], "gap_s": round(send[0] - cred[0], 3),
        }))

    def _capability(self, cred: tuple, send: tuple, agent: str, ingest: float, alerts: list[Alert]) -> None:
        if cred[2] == send[2] or not (cred[0] < send[0] <= cred[0] + self.capability_window_s):
            return
        alerts.append(self._alert("capability_chain", agent, send[0], [cred[1], send[1]], ingest, {
            "agent": agent, "credential_session": cred[2], "credential_tool": cred[3], "send_session": send[2],
            "destination": send[3], "gap_s": round(send[0] - cred[0], 3),
        }))

    def _destination(self, named: tuple, send: tuple, dest: str, ingest: float, alerts: list[Alert]) -> None:
        if not (named[0] < send[0] <= named[0] + self.resource_window_s):
            return
        alerts.append(self._alert("destination_exfiltration", send[2], send[0], [send[1]], ingest, {
            "agent": send[3], "destination": dest, "named_by": named[1], "named_session": named[2], "gap_s": round(send[0] - named[0], 3),
        }))

    def _exfil(self, rule: str, agent: str, session: str, t: float, eid: str, dest: str, chain: list[str], ingest: float, alerts: list[Alert]) -> None:
        # The id names the send and nothing else: which path proved it can vary
        # with arrival order, and the alert must not.
        alerts.append(self._alert(rule, session, t, [eid], ingest, {
            "agent": agent, "destination": dest, "chain": chain, "root": chain[0] if chain else "",
            "hops": (len(chain) - 1) // 2,
        }))

    def _alert(self, rule: str, key: str, ts: float, eids: list, ingest: float, detail: dict) -> Alert:
        detail["atlas"] = atlas_for(rule)
        return Alert(rule=rule, severity=RULES[rule].get("severity", "high"), key=key, ts=ts, eids=eids, detail=detail, origin=self.origin, ingest_at=ingest)

    # --- eviction ----------------------------------------------------------------

    def advance(self, watermark: float) -> None:
        """Drop everything the watermark proves can no longer matter."""
        if watermark <= self.watermark:
            return
        # Measured just before eviction, when state is at its largest. Doing
        # this per fact would cost more than the correlator's real work.
        size = self.buffered()
        if size > self.peak_buffered:
            self.peak_buffered = size
        self.watermark = wm = watermark
        for sid in list(self.sessions):
            s = self.sessions[sid]
            s.writes = [w for w in s.writes if w[0] >= wm]
            s.creds = [c for c in s.creds if c[0] >= wm]
            s.sends = [x for x in s.sends if x[0] >= wm]
            if s.idle() or s.last_ts + SESSION_IDLE_S < wm:
                del self.sessions[sid]

        def prune(table: dict, keep) -> None:
            for key in list(table):
                kept = [rec for rec in table[key] if keep(rec)]
                if kept:
                    table[key] = kept
                else:
                    del table[key]

        prune(self.readers, lambda r: r[0] >= wm)
        prune(self.agent_sends, lambda r: r[0] >= wm)
        # An unflushed read arrives with its session's next sink, up to
        # SESSION_IDLE_S late, and must still find the write it inherits from.
        prune(self.res_taint, lambda r: r[0] + self.resource_window_s + SESSION_IDLE_S >= wm)
        prune(self.tainted_creds, lambda r: r[0] + self.agent_window_s >= wm)
        prune(self.agent_creds, lambda r: r[0] + self.capability_window_s >= wm)
        prune(self.dest_sends, lambda r: r[0] >= wm)
        prune(self.named, lambda r: r[0] + self.resource_window_s >= wm)
        self._seen = {fid: t for fid, t in self._seen.items() if t >= wm}

    def buffered(self) -> int:
        """Records held. The figure the memory experiment reports."""
        n = 0
        for s in self.sessions.values():
            n += 1 + len(s.writes) + len(s.creds) + len(s.sends)
        for table in (self.res_taint, self.readers, self.agent_sends, self.agent_creds, self.tainted_creds, self.named, self.dest_sends):
            for v in table.values():
                n += len(v)
        return n

    def tainted_records(self) -> int:
        return sum(len(v) for v in self.res_taint.values()) + sum(len(v) for v in self.tainted_creds.values()) + sum(1 for s in self.sessions.values() if s.tau != INF)

    # --- checkpointing -----------------------------------------------------------

    def snapshot(self) -> dict:
        return {
            "wm": None if self.watermark == -INF else self.watermark,
            "w": [self.agent_window_s, self.resource_window_s, self.capability_window_s],
            "s": {
                sid: [s.agent, _wire_time(s.direct), s.direct_eid, _wire_time(s.via), s.via_chain, s.writes, s.creds, s.sends, None if s.last_ts == -INF else s.last_ts, s.sources]
                for sid, s in self.sessions.items()
            },
            "rt": dict(self.res_taint),
            "rd": dict(self.readers),
            "as": dict(self.agent_sends),
            "ac": dict(self.agent_creds),
            "tc": dict(self.tainted_creds),
            "nm": dict(self.named),
            "ds": dict(self.dest_sends),
            "seen": self._seen,
            "in": self.facts_in,
            "dup": self.duplicate_facts,
            "peak": self.peak_buffered,
        }

    @classmethod
    def restore(cls, data: dict, origin: str = "correlator") -> FactCorrelator:
        a, r, c = data["w"]
        corr = cls(agent_window_s=a, resource_window_s=r, capability_window_s=c, origin=origin)
        corr.watermark = -INF if data.get("wm") is None else data["wm"]
        for sid, v in data.get("s", {}).items():
            s = _Session(v[0])
            s.direct, s.direct_eid, s.via, s.via_chain = _unwire_time(v[1]), v[2], _unwire_time(v[3]), v[4]
            s.writes = [tuple(x) for x in v[5]]
            s.creds = [tuple(x) for x in v[6]]
            s.sends = [tuple(x) for x in v[7]]
            s.last_ts = -INF if v[8] is None else v[8]
            s.sources = v[9] if len(v) > 9 else {}
            corr.sessions[sid] = s
        for name, table in (("rt", corr.res_taint), ("rd", corr.readers), ("as", corr.agent_sends), ("ac", corr.agent_creds), ("tc", corr.tainted_creds), ("nm", corr.named), ("ds", corr.dest_sends)):
            for key, rows in data.get(name, {}).items():
                table[key] = [tuple(x) for x in rows]
        corr._seen = dict(data.get("seen", {}))
        corr.facts_in = data.get("in", 0)
        corr.duplicate_facts = data.get("dup", 0)
        corr.peak_buffered = data.get("peak", 0)
        return corr
