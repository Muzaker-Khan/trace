"""Run the distributed pipeline across real machines. See docs/CLUSTER.md.

On every worker machine, once per worker process:

    python benchmarks/cluster.py worker --url redis://BROKER:6379/0 --run RUN --workers W

On one machine, which also holds the correlator:

    python benchmarks/cluster.py driver --url redis://BROKER:6379/0 --run RUN --workers W --events 100000

Workers wait on the broker until the driver releases them, so they can start in any
order. It has only been run with all processes on one machine (tests/test_cluster.py),
which checks the mechanics. It hasn't been measured on separate machines.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from trace_engine.distributed import run_distributed, worker_main  # noqa: E402
from trace_engine.generator import WorkloadSpec, generate  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=("worker", "driver"))
    ap.add_argument("--url", required=True)
    ap.add_argument("--run", required=True, help="a name shared by every process of this run")
    ap.add_argument("--workers", type=int, required=True, help="how many worker processes in all")
    ap.add_argument("--partitions", type=int, default=32)
    ap.add_argument("--strategy", default="summary")
    ap.add_argument("--name", default=f"w{int(time.time() * 1000) % 100000}")
    ap.add_argument("--events", type=int, default=100_000)
    ap.add_argument("--response-bytes", type=int, default=1500)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    plan = Plan(args.strategy, "session")
    if args.role == "worker":
        worker_main(args.url, f"trace:{args.run}", plan.to_dict(), args.partitions, args.name, args.workers, {})
        return

    workload = generate(WorkloadSpec(events=args.events, response_bytes=args.response_bytes))
    reference = {a["id"] for a in run_sequential(workload).alerts}
    result = run_distributed(workload, plan, workers=args.workers, partitions=args.partitions, url=args.url, run_id=f"trace:{args.run}", spawn_workers=False)
    got = {a["id"] for a in result.alerts}
    report = {
        "workers": args.workers,
        "strategy": args.strategy,
        "events": args.events,
        "elapsed_s": round(result.elapsed_s, 3),
        "throughput_eps": round(args.events / result.elapsed_s, 1),
        "identical_to_sequential": got == reference,
        "alerts": len(got),
        "workers_seen": len(result.worker_stats),
        "worker_bytes": result.comm["workers_to_correlator_bytes"],
    }
    print(json.dumps(report, indent=1))
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
