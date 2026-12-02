"""Live mode: the same distributed pipeline, running continuously.

`python -m trace_engine worker` / `correlator` are the docker compose
services; the engine API (api.py) is the router — it replays synthetic
traffic at a chosen rate and accepts real tool-call events from the
detection service on POST /ingest. Scale workers with
`docker compose up --scale engine-worker=N`; kill one from the dashboard
(or with `docker kill`) and watch its partitions move.
"""

from __future__ import annotations

import os
import time

from .catalog import Catalog
from .distributed import DistributedWorker, Keys, _redis
from .model import dumps, loads
from .node import CorrelatorNode
from .processor import Plan

LIVE_RUN = "trace:live"
ALERTS_MAXLEN = 5_000


def live_plan() -> Plan:
    return Plan(os.environ.get("TRACE_STRATEGY", "summary"), os.environ.get("TRACE_PARTITION_KEY", "session"))


def run_live_worker(url: str, partitions: int, name: str) -> None:
    w = DistributedWorker(url, LIVE_RUN, live_plan(), partitions, name)
    w.started = True
    k = w.k
    print(f"[trace-engine] worker {w.me} joining {LIVE_RUN} ({partitions} partitions, plan {live_plan()})", flush=True)
    last_beat = 0.0
    while True:
        now = time.time()
        if now - last_beat >= w.heartbeat_s:
            # Fault injection for the demo: the API marks a victim; it dies the
            # way a crashed process does — no cleanup, no final checkpoint.
            victim = w.r.get(k.kill)
            if victim and victim.decode() in (w.me, "any"):
                w.r.delete(k.kill)
                print(f"[trace-engine] worker {w.me} crashing on request (fault injection)", flush=True)
                os._exit(137)
            w.heartbeat()
            w.rebalance()
            w.r.hset(k.livestats, w.me, dumps({**w.stats, "partitions": sorted(w.procs), "at": now}))
            last_beat = now
        w.step()


CORR_CHECKPOINT_S = 5.0


def run_live_correlator(url: str, partitions: int, run: str = LIVE_RUN, stop=None, start: bytes = b"$") -> None:
    """PDC(fault-tolerance): the correlator checkpoints its join state,
    watermarks, recent alert ids and stream offset every CORR_CHECKPOINT_S,
    in the SAME Redis transaction as the alerts it publishes. A restarted
    correlator resumes from that point: buffered facts survive (so a chain
    straddling the restart is still found) and alerts already published are
    recognised. Before this, a restart kept only the offset and silently
    dropped every half-matched cross-partition chain."""
    r = _redis(url)
    k = Keys(run)
    node = CorrelatorNode(live_plan(), Catalog(), range(partitions))
    # No checkpoint yet: start at "$" (only new output) so a first start
    # doesn't replay whatever history the broker still holds.
    last = start
    raw = r.get(k.corr_ckpt)
    if raw:
        ck = loads(raw)
        node.restore(ck)
        last = ck["offset"].encode()
    print(f"[trace-engine] correlator reading {k.out} from {last!r} (restored: {bool(raw)})", flush=True)
    stats = loads(r.get(k.corrstats) or b"{}")
    published = stats.get("alerts_published", 0)
    last_ckpt = 0.0
    while stop is None or not stop.is_set():
        resp = r.xread({k.out: last}, count=512, block=200 if stop is not None else 1000)
        before = set(node.sink.alerts)
        for _, entries in resp or ():
            for entry_id, fields in entries:
                node.on_message(fields[b"m"])
                last = entry_id
        fresh = [a for aid, a in node.sink.alerts.items() if aid not in before and a is not None]
        now = time.time()
        pipe = r.pipeline(transaction=True)  # MULTI/EXEC: alerts and checkpoint land together
        for a in fresh:
            pipe.xadd(k.alerts, {b"a": dumps(a.to_wire())}, maxlen=ALERTS_MAXLEN, approximate=True)
        published += len(fresh)
        if now - last_ckpt >= CORR_CHECKPOINT_S and last not in (b"$", b"0-0"):
            pipe.set(k.corr_ckpt, dumps({"offset": last.decode(), **node.snapshot()}))
            last_ckpt = now
        pipe.set(k.corrstats, dumps({**node.stats(), "alerts_published": published, "watermark": node.global_wm if node.global_wm > -1e300 else None, "checkpoint_at": last_ckpt, "at": now}))
        pipe.execute()
        # Keep the dedup index bounded in a process that never finishes.
        if len(node.sink.alerts) > 50_000:
            for aid in list(node.sink.alerts)[:25_000]:
                del node.sink.alerts[aid]
