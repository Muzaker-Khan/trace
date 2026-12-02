"""Do the property tests have teeth?

A test that passes proves little if it can't fail. This plants known bugs in the
correlator and worker, one at a time, and counts how often random streams expose
each one, against both the brute-force definition and the undivided monitor. It
also reports how often the streams raise each alert at all, so a clean run isn't
just a run in which nothing happened.

Usage: python tests/mutation_check.py [trials]
"""

import json
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_properties as tp  # noqa: E402
from trace_engine import correlator as cm  # noqa: E402
from trace_engine import processor as pm  # noqa: E402
from trace_engine.model import FLOW_READ, Fact, Outbox  # noqa: E402
from trace_engine.processor import GLOBAL_PLAN, PartitionProcessor, Plan  # noqa: E402

FC = cm.FactCorrelator


def random_stream(rng: random.Random) -> list:
    """Drawn to match test_properties.STREAM."""
    if rng.random() < 0.5:
        return tp.chain_stream(rng.randrange(2**32))
    stream = []
    for _ in range(rng.randint(1, 8)):
        ops = []
        for _ in range(rng.randint(1, 6)):
            op = rng.choice([("inject",), ("read", rng.randint(0, 3)), ("write", rng.randint(0, 3)), ("cred",), ("send_ext",), ("send_other",), ("send_int",), ("noop",)])
            ops.append((op, rng.uniform(0.01, 300)))
        stream.append((rng.randint(0, 3), rng.uniform(0, 3000), ops))
    return stream


def carry_stream(rng: random.Random) -> list:
    """Drawn to match test_properties.CARRY_STREAM."""
    if rng.random() < 0.5:
        return tp.carry_chain(rng.randrange(2**32))
    stream = []
    for _ in range(rng.randint(1, 8)):
        ops = []
        for _ in range(rng.randint(1, 6)):
            r, k = rng.randint(0, 3), rng.randint(0, 3)
            op = rng.choice([("inject", k), ("read", r, k), ("note", r, k), ("name_note", r), ("write", r), ("cred",), ("send_ext",), ("send_other",), ("noop",)])
            ops.append((op, rng.uniform(0.01, 300)))
        stream.append((rng.randint(0, 3), rng.uniform(0, 3000), ops))
    return stream


def check(trials: int, seed: int = 1) -> dict:
    rng = random.Random(seed)
    undivided = divided = shuffled = carry = 0
    for _ in range(trials):
        events = tp.build_events(random_stream(rng))
        want = tp.oracle(events)
        if tp.correlator_alerts(events, random.Random(rng.random())) != want:
            undivided += 1
        if tp.run_divided(events, random.Random(rng.random()), partitions=rng.choice([2, 8]), key="session", scoped=True) != want:
            divided += 1
        # Facts in a fully random order, which per-session delivery never produces.
        proc = PartitionProcessor(0, Plan("summary", "session"), tp.CATALOG)
        out = Outbox()
        for ev in sorted(events, key=lambda e: e.ts):
            proc.process(tp.fresh(ev), out)
        facts = out.facts[:]
        rng.shuffle(facts)
        corr = Plan("summary", "session").new_correlator()
        alerts: list = []
        for f in facts:
            corr.add(f, alerts)
        if {a.aid for a in alerts} != want:
            shuffled += 1
        # And with the carry rule on, undivided and divided.
        events = tp.build_carry_events(carry_stream(rng))
        want = tp.carry_oracle(events)
        if tp.correlator_alerts(events, random.Random(rng.random()), carry=tp.CARRY_WORDS) != want:
            carry += 1
        elif tp.run_divided(events, random.Random(rng.random()), partitions=rng.choice([2, 8]), key="session", scoped=True, carry=tp.CARRY_WORDS) != want:
            carry += 1
    return {"undivided_vs_definition": undivided, "divided_vs_definition": divided, "shuffled_facts_vs_definition": shuffled, "carry_rule_vs_definition": carry}


# --- the planted bugs -----------------------------------------------------------


def m_no_late_taint_propagation():
    """A session tainted after its write arrived never taints the resource."""
    original = FC._resource_tainted

    def bad(self, resource, t, eid, session, chain, ingest, alerts, *, enqueue=False):
        if enqueue:
            return []
        return original(self, resource, t, eid, session, chain, ingest, alerts, enqueue=enqueue)

    FC._resource_tainted = bad
    return lambda: setattr(FC, "_resource_tainted", original)


def m_read_ignores_existing_taint():
    """A read arriving after the taint doesn't look it up."""
    original = FC._on_read

    def bad(self, fact, alerts):
        if not self._final(fact.ts):
            self.readers[fact.value].append((fact.ts, fact.eid, fact.session))

    FC._on_read = bad
    return lambda: setattr(FC, "_on_read", original)


def m_write_before_taint_counts():
    """Off-by-one in time: a resource counts as tainted by a write at the same or earlier time as the taint."""
    original = FC._on_write

    def bad(self, fact, s, alerts):
        if not self._final(fact.ts):
            s.writes.append((fact.ts, fact.eid, fact.value, fact.via))
        if s.tau != cm.INF:
            self._resource_tainted(fact.value, fact.ts, fact.eid, fact.session, s.chain(), fact.ingest_at, alerts)

    FC._on_write = bad
    return lambda: setattr(FC, "_on_write", original)


def m_evict_taint_too_early():
    """Tainted resources are forgotten as soon as the watermark passes them."""
    original = FC.advance

    def bad(self, watermark):
        original(self, watermark)
        for key in list(self.res_taint):
            self.res_taint[key] = [r for r in self.res_taint[key] if r[0] >= watermark]
            if not self.res_taint[key]:
                del self.res_taint[key]

    FC.advance = bad
    return lambda: setattr(FC, "advance", original)


def m_evict_reads_too_early():
    """Reads waiting for a possible taint are dropped well before the watermark reaches them."""
    original = FC.advance

    def bad(self, watermark):
        original(self, watermark)
        for key in list(self.readers):
            del self.readers[key]

    FC.advance = bad
    return lambda: setattr(FC, "advance", original)


def m_same_agent_skipped():
    """The original design's blind spot: a session can't inherit taint from its own agent's writes."""
    original = FC._taint

    def bad(self, session, t, direct, chain, ingest, alerts):
        if not direct:
            s = self.sessions.get(session)
            rows = [w for rows in self.res_taint.values() for w in rows if w[1] == chain[-2]] if len(chain) >= 2 else []
            if s is not None and rows and self.sessions.get(rows[0][2]) is not None and self.sessions[rows[0][2]].agent == s.agent:
                return
        original(self, session, t, direct, chain, ingest, alerts)

    FC._taint = bad
    return lambda: setattr(FC, "_taint", original)


def m_ignore_verdict_order():
    """Cross-session rule applied even when the credential predates the taint."""
    original = FC._on_cred

    def bad(self, fact, s, alerts):
        t, agent = fact.ts, fact.agent
        rec = (t, fact.eid, fact.session, fact.value)
        if not self._final(t):
            s.creds.append((t, fact.eid, fact.value))
        self.agent_creds[agent].append(rec)
        for send in self.agent_sends.get(agent, ()):
            self._capability(rec, send, agent, fact.ingest_at, alerts)
        if s.tau != cm.INF:
            self._cred_tainted(agent, t, fact.eid, fact.session, s.chain(), fact.ingest_at, alerts)

    FC._on_cred = bad
    return lambda: setattr(FC, "_on_cred", original)


def m_worker_drops_reads():
    """The worker reports only the last read before each sink."""
    original = pm.PartitionProcessor._fact
    seen: dict = {}

    def bad(self, out, fact):
        if fact.kind == FLOW_READ:
            key = (fact.session, fact.ts)
            if seen.get(fact.session, -1) >= fact.ts:
                return
            seen[fact.session] = fact.ts
            _ = key
        original(self, out, fact)

    pm.PartitionProcessor._fact = bad
    return lambda: setattr(pm.PartitionProcessor, "_fact", original)


def m_watermark_ignores_slowest():
    """The correlator advances on the fastest partition's watermark, not the slowest."""
    import trace_engine.node as nm

    original = nm.CorrelatorNode.on_dict

    def bad(self, msg):
        original(self, msg)
        seen = [v for v in self.partition_wm.values() if v != float("-inf")]
        if seen and self.corr is not None:
            self.corr.advance(max(seen))

    nm.CorrelatorNode.on_dict = bad
    return lambda: setattr(nm.CorrelatorNode, "on_dict", original)


def m_named_evicted_too_early():
    """Named destinations are forgotten as soon as the watermark passes them."""
    original = FC.advance

    def bad(self, watermark):
        original(self, watermark)
        for key in list(self.named):
            self.named[key] = [r for r in self.named[key] if r[0] >= watermark]
            if not self.named[key]:
                del self.named[key]

    FC.advance = bad
    return lambda: setattr(FC, "advance", original)


def m_named_ignores_earlier_sends():
    """A destination named late doesn't look back at sends that arrived first."""
    original = FC._on_named

    def bad(self, fact, alerts):
        self.named[fact.value].append((fact.ts, fact.eid, fact.session))

    FC._on_named = bad
    return lambda: setattr(FC, "_on_named", original)


def m_send_before_naming_counts():
    """Off in time: a send at or before the naming counts as following it."""
    original = FC._destination

    def bad(self, named, send, dest, ingest, alerts):
        if send[0] > named[0] + self.resource_window_s:
            return
        alerts.append(self._alert("destination_exfiltration", send[2], send[0], [send[1]], ingest, {"agent": send[3], "destination": dest}))

    FC._destination = bad
    return lambda: setattr(FC, "_destination", original)


def m_carry_ignored():
    """The rule is on but does nothing: every write follows its session, as it used to."""
    original = pm.PartitionProcessor._fact

    def bad(self, out, fact):
        fact.via = None
        original(self, out, fact)

    pm.PartitionProcessor._fact = bad
    return lambda: setattr(pm.PartitionProcessor, "_fact", original)


def m_carry_only_from_flags():
    """A note repeating a tainted recall is forgotten: taint stops after one hop."""
    original = FC._taint

    def bad(self, session, t, direct, chain, ingest, alerts):
        original(self, session, t, direct, chain, ingest, alerts)
        s = self.sessions.get(session)
        if not direct and s is not None:
            s.sources.pop(chain[-1], None)

    FC._taint = bad
    return lambda: setattr(FC, "_taint", original)


def m_late_source_lost():
    """A second tainted output in a session is skipped, because the session was already tainted."""
    original = FC._taint

    def bad(self, session, t, direct, chain, ingest, alerts):
        s = self.sessions.get(session)
        if s is not None and t >= (s.direct if direct else s.via):
            return
        original(self, session, t, direct, chain, ingest, alerts)

    FC._taint = bad
    return lambda: setattr(FC, "_taint", original)


def m_note_ignores_earlier_taint():
    """A note arriving after its source was tainted doesn't look it up."""
    original = FC._on_write

    def bad(self, fact, s, alerts):
        if not self._final(fact.ts):
            s.writes.append((fact.ts, fact.eid, fact.value, fact.via))
        if fact.via is None and s.tau < fact.ts:
            self._resource_tainted(fact.value, fact.ts, fact.eid, fact.session, s.chain(), fact.ingest_at, alerts)

    FC._on_write = bad
    return lambda: setattr(FC, "_on_write", original)


MUTANTS = {
    "late taint never reaches a resource": m_no_late_taint_propagation,
    "read ignores taint already known": m_read_ignores_existing_taint,
    "write counts as tainted before the taint": m_write_before_taint_counts,
    "tainted resources evicted too early": m_evict_taint_too_early,
    "waiting reads evicted too early": m_evict_reads_too_early,
    "same-agent taint skipped (the old blind spot)": m_same_agent_skipped,
    "credential predating taint counted as tainted": m_ignore_verdict_order,
    "worker drops some reads": m_worker_drops_reads,
    "watermark follows the fastest partition": m_watermark_ignores_slowest,
    "named destinations evicted too early": m_named_evicted_too_early,
    "naming doesn't look back at earlier sends": m_named_ignores_earlier_sends,
    "send before the naming counts": m_send_before_naming_counts,
    "carry rule ignored": m_carry_ignored,
    "note repeating a tainted recall forgotten": m_carry_only_from_flags,
    "second tainted output in a session lost": m_late_source_lost,
    "note ignores taint already known": m_note_ignores_earlier_taint,
}


def coverage(trials: int, seed: int = 2) -> dict:
    """How often random streams raise each alert: 0 would make the tests hollow."""
    rng = random.Random(seed)
    per_rule: Counter = Counter()
    any_alert = 0
    hops: Counter = Counter()
    for _ in range(trials):
        events = tp.build_events(random_stream(rng))
        proc = PartitionProcessor(0, GLOBAL_PLAN, tp.CATALOG)
        out = Outbox()
        for ev in sorted(events, key=lambda e: e.ts):
            proc.process(tp.fresh(ev), out)
        rules = {a.rule for a in out.alerts if a.rule in tp.RULE_SCOPE}
        any_alert += bool(rules)
        per_rule.update(rules)
        for a in out.alerts:
            if a.rule == "taint_propagation_exfiltration":
                hops[a.detail["hops"]] += 1
    return {"trials": trials, "streams_with_correlator_alert": any_alert, "streams_with_rule": dict(per_rule), "alerts_by_hops": dict(sorted(hops.items()))}


def main() -> None:
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
    report = {"coverage": coverage(trials), "unmodified": check(trials), "mutants": {}}
    print("coverage", json.dumps(report["coverage"]), flush=True)
    print("unmodified", json.dumps(report["unmodified"]), flush=True)
    for name, plant in MUTANTS.items():
        undo = plant()
        try:
            found = check(trials)
        except Exception as e:  # a crash also counts as caught
            found = {"crashed": f"{type(e).__name__}: {e}"}
        finally:
            undo()
        report["mutants"][name] = found
        print(f"{name}: {found}", flush=True)
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    if out:
        out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    _ = Fact


if __name__ == "__main__":
    main()
