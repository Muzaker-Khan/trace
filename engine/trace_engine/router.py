"""Ingest: split one telemetry stream into P keyed sub-streams.

Shared by the parallel and distributed runtimes; only the `send_*` callbacks
differ (a multiprocessing queue vs a Redis stream).
"""

from __future__ import annotations

import time
from collections.abc import Callable

from .partitioning import partition_of


def key_index(partition_key: str) -> int:
    """Which field of a workload record (ts, session, agent, raw) is the key."""
    return {"session": 1, "agent": 2}[partition_key]


def route(
    records,
    *,
    partitions: int,
    partition_key: str,
    batch: int,
    disorder_s: float,
    send_batch: Callable[[int, bytes, int, float], None],
    send_watermark: Callable[[float], None],
    send_eos: Callable[[], None],
    watermark_every: int = 4096,
    rate: float | None = None,
    tap: Callable[[tuple, int], None] | None = None,
) -> dict:
    """PDC(decomposition, partitioning): domain decomposition of the event
    stream. Each event goes to partition hash(key) mod P, so every event of a
    session (or of an agent) lands in the same partition, in arrival order —
    the property all per-key state relies on.

    PDC(granularity): events travel in batches of `batch`. Per-message costs
    (queue locking, pickling, a Redis round trip, JSON framing) are paid once
    per batch instead of once per event; the price is latency, since an event
    waits for its batch to fill. The batch-size sweep measures that trade.

    PDC(synchronization): every `watermark_every` events the router flushes
    all partitions and then sends a watermark — max event time routed minus
    the bounded disorder. It travels in-band, behind the events it covers, so
    a worker that forwards it has provably processed everything before it.

    tap: called with every (record, partition) as it is routed — how the
    verifier gets its independent copies (verification.py).

    rate: if set, events are released on an open-loop schedule and each
    batch's ingest time is its *intended* release time, not when the router
    got round to it — latency then includes any lag the system builds up
    (avoids coordinated omission).
    """
    k = key_index(partition_key)
    buffers: list[list[bytes]] = [[] for _ in range(partitions)]
    owner_cache: dict[str, int] = {}
    max_ts = float("-inf")
    since_wm = 0
    routed = 0
    batches = 0
    bytes_out = 0
    t_start = time.time()
    flush_every = max(1, int(rate * 0.05)) if rate else None  # paced runs flush every ~50 ms

    def flush(p: int) -> None:
        nonlocal batches, bytes_out
        buf = buffers[p]
        if not buf:
            return
        payload = b"[" + b",".join(buf) + b"]"
        ingest = t_start + routed / rate if rate else time.time()
        if rate:
            delay = ingest - time.time()
            if delay > 0:
                time.sleep(delay)
        send_batch(p, payload, len(buf), ingest)
        batches += 1
        bytes_out += len(payload)
        buffers[p] = []

    for rec in records:
        key = rec[k]
        p = owner_cache.get(key)
        if p is None:
            p = owner_cache[key] = partition_of(key, partitions)
        buffers[p].append(rec[3])
        if tap is not None:
            tap(rec, p)
        routed += 1
        if rec[0] > max_ts:
            max_ts = rec[0]
        if len(buffers[p]) >= batch:
            flush(p)
        since_wm += 1
        if since_wm >= watermark_every or (flush_every and routed % flush_every == 0):
            for q in range(partitions):
                flush(q)
            if since_wm >= watermark_every:
                send_watermark(max_ts - disorder_s)
                since_wm = 0

    for q in range(partitions):
        flush(q)
    send_eos()
    return {"events": routed, "batches": batches, "bytes": bytes_out}
