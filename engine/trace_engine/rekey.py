"""The re-keyed baseline: what a stream-processing framework gives you directly.

After a first stage keyed by session, a framework such as Kafka Streams or Flink
re-partitions the stream on each rule's join key: by agent for the credential
rules, by resource for the taint rule. Each shard is an ordinary keyed operator,
so this is complete for rules whose evidence meets at one key, and it needs no
single correlator, which is its appeal.

Its limit is that each stage is one join. A session's taint can come only from
what its own worker saw, so a chain that passes through a second resource needs
another stage per hop, or a feedback loop. The experiments measure that against
the fixed point in correlator.py.

PDC(partitioning): the shard is hash(join key) mod K, so a rule's evidence is
co-located by construction.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict

from .model import FLOW_CRED, FLOW_INJECTED, FLOW_NAMED, FLOW_READ, FLOW_SEND, FLOW_WRITE, Alert, Fact, dumps, loads
from .rules import RULES, atlas_for

# Keyed records a worker sends to stage two, as lists:
K_CRED = "c"  # [K_CRED, agent, session, t, eid, tainted?]
K_SEND = "s"  # [K_SEND, agent, session, t, eid]
K_WRITE = "w"  # [K_WRITE, resource, session, t, eid]   only from a session tainted on this worker
K_READ = "r"  # [K_READ, resource, session, read_t, send_eid, send_t]   a read later followed by a send
K_NAMED = "n"  # [K_NAMED, destination, session, t, eid]   flagged content named this destination
K_DEST = "d"  # [K_DEST, destination, session, t, eid]   a send to this destination


def shard_partition(index: int) -> int:
    """A shard's place in the sink's end-of-stream table, clear of the partitions."""
    return -2 - index


def _new_alert(rule: str, key: str, ts: float, eids: list, origin: str, ingest: float) -> Alert:
    return Alert(rule, RULES[rule].get("severity", "high"), key, ts, eids, {"atlas": atlas_for(rule)}, origin, ingest)


class RekeyStage:
    """Worker side. Knows only the sessions this partition owns."""

    def __init__(self):
        self.injected: dict[str, float] = {}  # session -> earliest injection
        self.reads: dict[str, list[tuple]] = {}  # session -> [(resource, t)]

    def on_fact(self, f: Fact, out) -> None:
        tau = self.injected.get(f.session, math.inf)
        if f.kind == FLOW_INJECTED:
            self.injected[f.session] = min(tau, f.ts)
        elif f.kind == FLOW_NAMED:
            out.keyed.append((f.value, [K_NAMED, f.value, f.session, f.ts, f.eid]))
        elif f.kind == FLOW_READ:
            self.reads.setdefault(f.session, []).append((f.value, f.ts))
        elif f.kind == FLOW_WRITE:
            if tau < f.ts:
                out.keyed.append((f.value, [K_WRITE, f.value, f.session, f.ts, f.eid]))
        elif f.kind == FLOW_CRED:
            out.keyed.append((f.agent, [K_CRED, f.agent, f.session, f.ts, f.eid, tau < f.ts]))
        elif f.kind == FLOW_SEND:
            out.keyed.append((f.agent, [K_SEND, f.agent, f.session, f.ts, f.eid]))
            for dest in f.value.split(","):
                if dest:
                    out.keyed.append((dest, [K_DEST, dest, f.session, f.ts, f.eid]))
            for resource, read_t in self.reads.get(f.session, ()):
                out.keyed.append((resource, [K_READ, resource, f.session, read_t, f.eid, f.ts]))
            if tau < f.ts:
                out.alerts.append(_new_alert("injection_exfiltration", f.session, f.ts, [f.eid], "local", f.ingest_at))

    def forget(self, session: str) -> None:
        self.injected.pop(session, None)
        self.reads.pop(session, None)


class RekeyShard:
    """Stage two: one keyed operator joining by agent and by resource, in event time."""

    def __init__(self, plan):
        self.plan = plan
        self.creds: dict[str, list[tuple]] = defaultdict(list)  # agent -> [(t, eid, session, tainted)]
        self.sends: dict[str, list[tuple]] = defaultdict(list)  # agent -> [(t, eid, session)]
        self.writes: dict[str, list[tuple]] = defaultdict(list)  # resource -> [t]
        self.reads: dict[str, list[tuple]] = defaultdict(list)  # resource -> [(read_t, send_eid, session, send_t)]
        self.named: dict[str, list[float]] = defaultdict(list)  # destination -> [t]
        self.dest_sends: dict[str, list[tuple]] = defaultdict(list)  # destination -> [(t, eid, session)]
        self.watermark = -math.inf
        self.peak_buffered = 0

    def add(self, rec: list, ingest: float, alerts: list[Alert]) -> None:
        tag, key = rec[0], rec[1]
        if tag == K_CRED:
            cred = (rec[3], rec[4], rec[2], rec[5])
            self.creds[key].append(cred)
            for send in self.sends.get(key, ()):
                self._join_agent(cred, send, key, ingest, alerts)
        elif tag == K_SEND:
            send = (rec[3], rec[4], rec[2])
            if send[0] >= self.watermark:
                self.sends[key].append(send)
            for cred in self.creds.get(key, ()):
                self._join_agent(cred, send, key, ingest, alerts)
        elif tag == K_WRITE:
            self.writes[key].append(rec[3])
            for read in self.reads.get(key, ()):
                self._join_resource(rec[3], read, ingest, alerts)
        elif tag == K_NAMED:
            self.named[key].append(rec[3])
            for send in self.dest_sends.get(key, ()):
                self._join_destination(rec[3], send, ingest, alerts)
        elif tag == K_DEST:
            send = (rec[3], rec[4], rec[2])
            if send[0] >= self.watermark:
                self.dest_sends[key].append(send)
            for named_t in self.named.get(key, ()):
                self._join_destination(named_t, send, ingest, alerts)
        else:
            read = (rec[3], rec[4], rec[2], rec[5])
            if read[0] >= self.watermark:
                self.reads[key].append(read)
            for write_t in self.writes.get(key, ()):
                self._join_resource(write_t, read, ingest, alerts)

    def _join_agent(self, cred: tuple, send: tuple, agent: str, ingest: float, alerts: list[Alert]) -> None:
        if cred[2] == send[2] or not cred[0] < send[0]:
            return
        if send[0] <= cred[0] + self.plan.capability_window_s:
            alerts.append(_new_alert("capability_chain", agent, send[0], [cred[1], send[1]], "shard", ingest))
        if cred[3] and send[0] <= cred[0] + self.plan.agent_window_s:
            alerts.append(_new_alert("cross_session_exfiltration", agent, send[0], [cred[1], send[1]], "shard", ingest))

    def _join_resource(self, write_t: float, read: tuple, ingest: float, alerts: list[Alert]) -> None:
        if write_t < read[0] <= write_t + self.plan.resource_window_s and read[0] < read[3]:
            alerts.append(_new_alert("taint_propagation_exfiltration", read[2], read[3], [read[1]], "shard", ingest))

    def _join_destination(self, named_t: float, send: tuple, ingest: float, alerts: list[Alert]) -> None:
        if named_t < send[0] <= named_t + self.plan.resource_window_s:
            alerts.append(_new_alert("destination_exfiltration", send[2], send[0], [send[1]], "shard", ingest))

    def buffered(self) -> int:
        return sum(len(v) for table in (self.creds, self.sends, self.writes, self.reads, self.named, self.dest_sends) for v in table.values())

    def advance(self, wm: float) -> None:
        if wm <= self.watermark:
            return
        self.peak_buffered = max(self.peak_buffered, self.buffered())
        self.watermark = wm
        agent_w = max(self.plan.agent_window_s, self.plan.capability_window_s)
        res_w = self.plan.resource_window_s

        def prune(table: dict, keep) -> None:
            for key in list(table):
                kept = [r for r in table[key] if keep(r)]
                if kept:
                    table[key] = kept
                else:
                    del table[key]

        prune(self.creds, lambda r: r[0] + agent_w >= wm)
        prune(self.sends, lambda r: r[0] >= wm)
        # A read reaches its shard with the session's send, up to the session's
        # idle limit late, and must still find the write it inherits from.
        from .correlator import SESSION_IDLE_S

        prune(self.writes, lambda t: t + res_w + SESSION_IDLE_S >= wm)
        prune(self.reads, lambda r: r[0] >= wm)
        prune(self.named, lambda t: t + res_w >= wm)
        prune(self.dest_sends, lambda r: r[0] >= wm)


def shard_loop(index: int, plan_d: dict, partitions: int, in_q, out_q, barrier) -> None:
    """A stage-two process. Its one input queue is fed by every worker."""
    from .processor import Plan

    shard = RekeyShard(Plan.from_dict(plan_d))
    marks = {p: -math.inf for p in range(partitions)}
    done: set[int] = set()
    stats = {"shard": index, "records": 0, "busy_s": 0.0}
    barrier.wait()
    while len(done) < partitions:
        raw = in_q.get()
        t = time.perf_counter()
        msg = loads(raw)
        alerts: list[Alert] = []
        ingest = msg.get("i", 0.0)
        for rec in msg.get("kf", ()):
            stats["records"] += 1
            shard.add(rec, ingest, alerts)
        for p, ts in msg.get("wm", {}).items():
            marks[int(p)] = max(marks[int(p)], ts)
        for p in msg.get("eos", ()):
            marks[int(p)] = math.inf
            done.add(int(p))
        low = min(marks.values())
        if low > -math.inf:
            shard.advance(low)
        stats["busy_s"] += time.perf_counter() - t
        if alerts:
            out_q.put(dumps({"al": [a.to_wire() for a in alerts]}))
    stats["peak_buffered"] = shard.peak_buffered
    out_q.put(dumps({"eos": [shard_partition(index)], "sh": stats}))
