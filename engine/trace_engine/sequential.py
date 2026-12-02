"""Sequential reference: one process, one partition, every rule local.

This is the baseline every speedup is measured against (T1), and the oracle
every parallel or distributed alert set is compared with (fidelity). It does
the same work per event as a worker — decode a JSON batch, run the same
PartitionProcessor — so the comparison measures execution strategy, not a
difference in code.
"""

from __future__ import annotations

import math
import time

from .catalog import Catalog
from .model import Outbox, ToolEvent, loads
from .node import AlertSink, RunResult
from .processor import GLOBAL_PLAN, PartitionProcessor, Plan


def run_sequential(workload, *, batch: int = 64, watermark_every: int = 4096, plan: Plan | None = None, catalog: Catalog | None = None) -> RunResult:
    catalog = catalog or Catalog()
    proc = PartitionProcessor(0, plan.as_global() if plan else GLOBAL_PLAN, catalog)
    sink = AlertSink()
    disorder = workload.spec.disorder_s
    records = workload.records

    t0 = time.perf_counter()
    max_ts = -math.inf
    since_wm = 0
    for i in range(0, len(records), batch):
        chunk = records[i : i + batch]
        payload = b"[" + b",".join(r[3] for r in chunk) + b"]"
        ingest = time.time()
        out = Outbox()
        for d in loads(payload):
            proc.process(ToolEvent.from_wire(d), out, ingest)
        now = time.time()
        for a in out.alerts:
            sink.add(a, now)
        for r in chunk:
            if r[0] > max_ts:
                max_ts = r[0]
        since_wm += len(chunk)
        if since_wm >= watermark_every:
            proc.advance_watermark(max_ts - disorder)
            since_wm = 0
    proc.advance_watermark(math.inf)
    elapsed = time.perf_counter() - t0

    return RunResult(
        mode="sequential",
        strategy="global",
        partition_key="global",
        workers=1,
        partitions=1,
        batch=batch,
        events=len(records),
        elapsed_s=elapsed,
        alerts=[a.to_wire() for a in sink.alerts.values()],
        worker_stats=[{"worker": 0, "events": len(records), "busy_s": elapsed}],
        correlator={
            "duplicate_alerts": sink.duplicates,
            "peak_buffered": proc.local.peak_buffered,
            "tainted_records": proc.local.tainted_records(),
        },
    )
