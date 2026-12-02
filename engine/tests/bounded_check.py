"""Bounded exhaustive check of the completeness claim (supplement, "The Claim").

The property tests sample streams at random. This checks every stream within a small bound instead:
two sessions, each of one to three operations from {inject, read r0, write r0, credential, send out},
on one agent or two, in two timings (interleaved within the disorder limit, and the second session
after the resource window). For each stream it compares the brute-force evaluator of the written
rules (test_properties.oracle, which shares no code with the correlator) with
  1. the undivided monitor under every arrival order that keeps each session's order (interleaved
     timing), with eviction running after every event behind an honest marker, and
  2. the divided monitor with two partitions, divided by session and by agent, under every
     interleaving of the two partitions' outputs at the correlator (each partition's marker last).
Prints the counts and every counterexample. Usage: python tests/bounded_check.py [--limit N]
"""

from __future__ import annotations

import argparse
import itertools
import math
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_properties import CATALOG, DISORDER_S, RULE_SCOPE, build_events, fresh, oracle  # noqa: E402
from trace_engine.correlator import RESOURCE_WINDOW_S  # noqa: E402
from trace_engine.model import Outbox  # noqa: E402
from trace_engine.node import CorrelatorNode  # noqa: E402
from trace_engine.partitioning import partition_of  # noqa: E402
from trace_engine.processor import GLOBAL_PLAN, PartitionProcessor, Plan  # noqa: E402

OPS = (("inject",), ("read", 0), ("write", 0), ("cred",), ("send_ext",))


def sequences(max_len: int = 3):
    for n in range(1, max_len + 1):
        yield from itertools.product(OPS, repeat=n)


def streams():
    seqs = list(sequences())
    for a, b in itertools.product(seqs, repeat=2):
        for agents in ((0, 0), (0, 1)):
            # Interleaved: both sessions within 0.7 s, so any order keeps every event within the disorder limit.
            yield "interleaved", [(agents[0], 1.0, [(op, 0.3) for op in a]), (agents[1], 1.1, [(op, 0.3) for op in b])]
            # Apart: the second session starts after the first one's taint has left the resource window.
            yield "apart", [(agents[0], 1.0, [(op, 0.3) for op in a]), (agents[1], 10.0 + RESOURCE_WINDOW_S, [(op, 0.3) for op in b])]


def interleavings(xs: list, ys: list):
    n, m = len(xs), len(ys)
    for picks in itertools.combinations(range(n + m), n):
        out, i, j, chosen = [], 0, 0, set(picks)
        for k in range(n + m):
            if k in chosen:
                out.append(xs[i]); i += 1  # noqa: E702
            else:
                out.append(ys[j]); j += 1  # noqa: E702
        yield out


def undivided(order) -> set[str]:
    proc = PartitionProcessor(0, GLOBAL_PLAN, CATALOG)
    out = Outbox()
    max_ts = -math.inf
    for ev in order:
        proc.process(fresh(ev), out)
        max_ts = max(max_ts, ev.ts)
        proc.advance_watermark(max_ts - DISORDER_S)  # honest: nothing later than this can still arrive
    proc.advance_watermark(math.inf)
    return {a.aid for a in out.alerts if a.rule in RULE_SCOPE}


def divided_queues(events, key: str, partitions: int = 2) -> dict[int, list[dict]]:
    plan = Plan("summary", key)
    procs = {p: PartitionProcessor(p, plan, CATALOG) for p in range(partitions)}
    queues: dict[int, list[dict]] = {p: [] for p in range(partitions)}
    max_ts = -math.inf
    for ev in sorted(events, key=lambda e: e.ts):
        p = partition_of(ev.session if key == "session" else ev.agent, partitions)
        out = Outbox()
        procs[p].process(fresh(ev), out)
        if not out.empty():
            queues[p].append({"al": [a.to_wire() for a in out.alerts], "fa": [f.to_wire() for f in out.facts], "i": 0.0})
        max_ts = max(max_ts, ev.ts)
    # One marker per partition, after its last output: a marker after every event multiplies the
    # interleavings beyond what can be enumerated. Eviction per event is checked in the undivided runs.
    for q in range(partitions):
        procs[q].advance_watermark(max_ts - DISORDER_S)
        queues[q].append({"wm": {str(q): max_ts - DISORDER_S}})
        queues[q].append({"eos": [q]})
    return queues


def divided_alerts(queues: dict[int, list[dict]], key: str, order) -> set[str]:
    node = CorrelatorNode(Plan("summary", key), CATALOG, range(len(queues)))
    for msg in order:
        node.on_dict(msg)
    return {aid for aid, a in node.sink.alerts.items() if a.rule in RULE_SCOPE}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="stop after this many streams (0: all)")
    ap.add_argument("--out", type=Path, default=None, help="write the final counts here as JSON")
    args = ap.parse_args()
    started = time.time()
    counts = {"streams": 0, "with_alerts": 0, "undivided_orders": 0, "divided_interleavings": 0, "counterexamples": 0}
    for timing, stream in streams():
        counts["streams"] += 1
        events = build_events(stream)
        want = oracle(events)
        counts["with_alerts"] += bool(want)
        s0 = [e for e in events if e.session == "s0"]
        s1 = [e for e in events if e.session == "s1"]
        orders = interleavings(s0, s1) if timing == "interleaved" else [sorted(events, key=lambda e: e.ts)]
        for order in orders:
            counts["undivided_orders"] += 1
            got = undivided(order)
            if got != want:
                counts["counterexamples"] += 1
                print("COUNTEREXAMPLE undivided", timing, stream, [e.eid for e in order], sorted(want ^ got), flush=True)
        for key in ("session", "agent"):
            queues = divided_queues(events, key)
            for order in interleavings(queues[0], queues[1]):
                counts["divided_interleavings"] += 1
                got = divided_alerts(queues, key, order)
                if got != want:
                    counts["counterexamples"] += 1
                    print("COUNTEREXAMPLE divided", key, timing, stream, sorted(want ^ got), flush=True)
        if counts["streams"] % 5000 == 0:
            print(counts, f"{time.time() - started:.0f} s", flush=True)
        if args.limit and counts["streams"] >= args.limit:
            break
    print("FINAL", counts, f"{time.time() - started:.0f} s", flush=True)
    if args.out:
        import json  # noqa: PLC0415

        bound = {"sessions": 2, "operations_per_session": [1, 3], "operations": [list(o) for o in OPS], "agent_layouts": 2, "timings": ["interleaved", "apart"], "partitions_divided": 2, "division_keys": ["session", "agent"]}
        args.out.write_text(json.dumps({"bound": bound, **counts, "seconds": round(time.time() - started)}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
