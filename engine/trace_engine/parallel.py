"""Parallel runtime: worker processes on one machine.

Pipeline: router (this process) -> W partition workers -> 1 correlator.

PDC(pipeline): three stages run concurrently — while the router is still
splitting batch k+1, workers analyse batch k and the correlator merges the
output of batch k-1.

PDC(message-passing): the processes share no memory. Everything moves as
bytes through multiprocessing queues (pipes underneath), so this runtime has
the same communication structure as the distributed one, with a kernel pipe
in place of a network broker.

PDC(backpressure): every queue is bounded. When workers fall behind, the
router blocks on put() instead of buffering without limit — the producer is
slowed to the speed of the slowest consumer, and memory stays flat.

Processes are started with `spawn` on every OS (Windows and macOS have no
other choice; Linux defaults to forkserver from Python 3.14), so behaviour
and start-up cost are the same everywhere, and start-up is excluded from the
timed region by a barrier.
"""

from __future__ import annotations

import multiprocessing as mp
import time

from .catalog import Catalog
from .detectors import get_detector
from .metrics import peak_rss_bytes
from .model import Outbox, ToolEvent, dumps, loads
from .node import VERIFIER_PARTITION, CorrelatorNode, RunResult
from .partitioning import partition_of, static_owner
from .processor import PartitionProcessor, Plan
from .rekey import shard_loop
from .router import route
from .verification import Selector, verify_batch


def _ship(out_q, msg: dict, stats: dict) -> None:
    raw = dumps(msg)
    stats["msgs_out"] += 1
    stats["bytes_out"] += len(raw)
    out_q.put(raw)


def _ship_keyed(keyed: list, shard_qs: list, ingest: float, stats: dict) -> None:
    """PDC(partitioning): records with the same join key meet on one shard."""
    by_shard: dict[int, list] = {}
    for key, rec in keyed:
        by_shard.setdefault(partition_of(key, len(shard_qs)), []).append(rec)
    for s, recs in by_shard.items():
        _ship(shard_qs[s], {"kf": recs, "i": ingest}, stats)


def worker_loop(w: int, owned: list[int], plan_d: dict, in_q, out_q, barrier, lie_rate: float = 0.0, shard_qs: list | None = None, lie_selectively: bool = False) -> None:
    """PDC(partitioning): this worker exclusively owns the partitions in
    `owned` — all their keyed state lives here and nowhere else."""
    plan = Plan.from_dict(plan_d)
    catalog = Catalog()
    enrich_only = plan.forwards_events()
    shard_qs = shard_qs or []
    procs = {p: PartitionProcessor(p, plan, catalog, enrich_only=enrich_only) for p in owned}
    for proc in procs.values():
        proc.lie_rate = lie_rate  # fault injection (E7): a corrupted detector
        proc.lie_selectively = lie_selectively
    stats = {"worker": w, "partitions": len(procs), "events": 0, "batches": 0, "busy_s": 0.0, "msgs_out": 0, "bytes_out": 0, "bytes_in": 0}
    barrier.wait()
    while True:
        item = in_q.get()
        t = time.perf_counter()
        tag = item[0]
        if tag == "b":
            _, p, payload, n, ingest = item
            stats["bytes_in"] += len(payload)
            out = Outbox()
            proc = procs[p]
            for d in loads(payload):
                proc.process(ToolEvent.from_wire(d), out, ingest)
            stats["events"] += n
            stats["batches"] += 1
            if out.keyed:
                _ship_keyed(out.keyed, shard_qs, ingest, stats)
                out.keyed = []
            if not out.empty():
                msg: dict = {"w": w, "i": ingest}
                if out.alerts:
                    msg["al"] = [a.to_wire() for a in out.alerts]
                if out.facts:
                    msg["fa"] = [f.to_wire() for f in out.facts]
                if out.events:
                    msg["ev"] = [e.to_wire() for e in out.events]
                _ship(out_q, msg, stats)
        elif tag == "wm":
            ts = item[1]
            for proc in procs.values():
                proc.advance_watermark(ts)
            _ship(out_q, {"w": w, "wm": {str(p): ts for p in procs}}, stats)
            for q in shard_qs:
                _ship(q, {"wm": {str(p): ts for p in procs}}, stats)
        else:  # eos
            for q in shard_qs:
                _ship(q, {"eos": list(procs)}, stats)
            stats["busy_s"] += time.perf_counter() - t
            _ship(out_q, {"w": w, "eos": list(procs), "st": stats}, stats)
            return
        stats["busy_s"] += time.perf_counter() - t


def verifier_loop(v_q, out_q, barrier, detector: str = "pattern") -> None:
    """PDC(replication): an independent process that recomputes the verdict
    for the events the router selected. It never sees the workers' output,
    and the workers never learn what it checks.

    PDC(synchronization): it forwards watermarks like a partition does, behind
    the verdicts they cover, because a late verdict can still start a chain."""
    checker = get_detector(detector)
    barrier.wait()
    while True:
        item = v_q.get()
        if item[0] == "eos":
            out_q.put(dumps({"eos": [VERIFIER_PARTITION]}))
            return
        if item[0] == "wm":
            out_q.put(dumps({"wm": {str(VERIFIER_PARTITION): item[1]}}))
            continue
        records, busy = verify_batch(item[1], checker)
        out_q.put(dumps({"vf": records, "vc": len(item[1]), "vb": busy}))


def correlator_loop(plan_d: dict, partitions: int, out_q, res_q, barrier, verify: bool = False, shards: int = 0) -> None:
    node = CorrelatorNode(Plan.from_dict(plan_d), Catalog(), range(partitions))
    if verify:
        node.expect_verifier()
    node.expect_shards(shards)
    barrier.wait()
    busy = 0.0
    while not node.finished:
        raw = out_q.get()
        t = time.perf_counter()
        node.on_message(raw)
        busy += time.perf_counter() - t
    recovered = node.finish_verification()
    ledger = node.verification
    res_q.put(
        {
            "alerts": [a.to_wire() for a in node.sink.alerts.values() if a is not None],
            "stats": {**node.stats(), "busy_s": busy, "peak_rss_bytes": peak_rss_bytes()},
            "worker_stats": node.worker_stats,
            "verification": None
            if ledger is None
            else {
                "checked": ledger.checked,
                "proven_malicious": len(ledger.proven),
                "verifier_busy_s": round(ledger.verifier_busy_s, 4),
                "disagreements": sum(1 for a in recovered if a.rule == "detector_disagreement"),
            },
        }
    )


def run_parallel(
    workload,
    plan: Plan,
    *,
    workers: int,
    partitions: int = 32,
    batch: int = 64,
    queue_depth: int = 32,
    watermark_every: int = 4096,
    rate: float | None = None,
    verify: dict | None = None,
    shards: int | None = None,
) -> RunResult:
    """verify: {"policy": none|random|risk|full, "q": audit floor,
    "liar": worker index whose detector lies (or None), "lie_rate": 0..1,
    "selective": the liar spares what looks risky, "detector": the verifier's
    own detector} — risk-proportional verification (verification.py, E7).
    shards: stage-two processes for the `rekey` strategy (default W/2, at least 2)."""
    if partitions < workers:
        raise ValueError("need at least one partition per worker")
    verify = verify or {"policy": "none"}
    verifying = verify.get("policy", "none") != "none"
    ctx = mp.get_context("spawn")
    owner_of = [static_owner(p, workers) for p in range(partitions)]
    owned = [[p for p in range(partitions) if owner_of[p] == w] for w in range(workers)]
    in_qs = [ctx.Queue(maxsize=queue_depth) for _ in range(workers)]
    out_q = ctx.Queue(maxsize=queue_depth * workers * 4)
    res_q = ctx.Queue()
    # PDC(synchronization): a barrier is the start line — every process has
    # imported, built its state and is waiting before the clock starts, so
    # process start-up (hundreds of ms under spawn) is not counted as work.
    shard_count = (shards or max(2, workers // 2)) if plan.strategy == "rekey" else 0
    shard_qs = [ctx.Queue(maxsize=queue_depth * 4) for _ in range(shard_count)]
    barrier = ctx.Barrier(workers + 2 + (1 if verifying else 0) + shard_count)
    plan_d = plan.to_dict()
    liar, lie_rate = verify.get("liar"), float(verify.get("lie_rate", 0.0))
    selective = bool(verify.get("selective", False))
    procs = [
        ctx.Process(
            target=worker_loop,
            args=(w, owned[w], plan_d, in_qs[w], out_q, barrier, lie_rate if w == liar else 0.0, shard_qs, selective),
            name=f"trace-worker-{w}",
            daemon=True,
        )
        for w in range(workers)
    ]
    corr = ctx.Process(target=correlator_loop, args=(plan_d, partitions, out_q, res_q, barrier, verifying, shard_count), name="trace-correlator", daemon=True)
    extra_procs = [
        ctx.Process(target=shard_loop, args=(i, plan_d, partitions, shard_qs[i], out_q, barrier), name=f"trace-shard-{i}", daemon=True)
        for i in range(shard_count)
    ]
    selector = None
    if verifying:
        v_q = ctx.Queue(maxsize=queue_depth * 4)
        extra_procs.append(ctx.Process(target=verifier_loop, args=(v_q, out_q, barrier, verify.get("detector", plan.detector)), name="trace-verifier", daemon=True))
        selector = Selector(verify["policy"], float(verify.get("q", 0.05)))
        pending: list[bytes] = []

        def flush_pending():
            if pending:
                v_q.put(("b", pending[:]))
                pending.clear()

        def tap(rec, p):
            if selector.select(rec[3]):
                pending.append(rec[3])
                if len(pending) >= 64:
                    flush_pending()

        def watermark_all(ts):
            for q in in_qs:
                q.put(("wm", ts))
            flush_pending()
            v_q.put(("wm", ts))
    else:
        def watermark_all(ts):
            for q in in_qs:
                q.put(("wm", ts))

    for p in (*procs, corr, *extra_procs):
        p.start()

    barrier.wait()
    t0 = time.perf_counter()
    routed = route(
        workload.records,
        partitions=partitions,
        partition_key=plan.partition_key,
        batch=batch,
        disorder_s=workload.spec.disorder_s,
        send_batch=lambda p, payload, n, ingest: in_qs[owner_of[p]].put(("b", p, payload, n, ingest)),
        send_watermark=watermark_all,
        send_eos=lambda: [q.put(("eos",)) for q in in_qs],
        watermark_every=watermark_every,
        rate=rate,
        tap=tap if verifying else None,
    )
    if verifying:
        flush_pending()
        v_q.put(("eos",))
    result = res_q.get()
    elapsed = time.perf_counter() - t0
    for p in (*procs, corr, *extra_procs):
        p.join(timeout=30)

    out_bytes = sum(s.get("bytes_out", 0) for s in result["worker_stats"])
    out_msgs = sum(s.get("msgs_out", 0) for s in result["worker_stats"])
    return RunResult(
        mode="parallel",
        strategy=plan.strategy,
        partition_key=plan.partition_key,
        workers=workers,
        partitions=partitions,
        batch=batch,
        events=len(workload.records),
        elapsed_s=elapsed,
        alerts=result["alerts"],
        worker_stats=sorted(result["worker_stats"], key=lambda s: s["worker"]),
        comm={
            "router_to_workers_bytes": routed["bytes"],
            "router_to_workers_msgs": routed["batches"],
            "workers_to_correlator_bytes": out_bytes,
            "workers_to_correlator_msgs": out_msgs,
        },
        correlator=result["stats"],
        extra={
            "rate": rate,
            "verify": None
            if not verifying
            else {
                **verify,
                **(result.get("verification") or {}),
                "content_events": selector.seen,
                "selected": selector.selected,
                "overhead_pct": round(100.0 * selector.selected / max(1, selector.seen), 2),
            },
        },
    )
