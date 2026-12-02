"""What a broker crash costs, by durability setting.

Hard-kills a dedicated Redis (SIGKILL, so nothing gets flushed) partway through a run,
restarts it, and compares the alerts with an uninterrupted run. The same comparison
without a crash gives the throughput price of each setting.

  always    every write on disk before it is acknowledged
  everysec  fsync once a second, Redis's usual choice: can lose about a second
  off       no persistence, how docker-compose.yml runs the broker today

A single Redis stays a single point of failure while it is down: this measures
recovery from a restart. No replicated broker or failover was tested.

Runs on its own container and port, and never touches the project's other containers.

Usage: python benchmarks/broker_failure.py [--reps 3] [--events 30000]
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS  # noqa: E402
from trace_engine.distributed import _redis, run_distributed  # noqa: E402
from trace_engine.generator import WorkloadSpec, generate  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402

NAME = "trace-bench-redis"
PORT = 6381
URL = f"redis://127.0.0.1:{PORT}/0"
MODES = {
    "always": ["--appendonly", "yes", "--appendfsync", "always", "--save", ""],
    "everysec": ["--appendonly", "yes", "--appendfsync", "everysec", "--save", ""],
    "off": ["--appendonly", "no", "--save", ""],
}


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120).stdout.strip()


def start_broker(mode: str) -> None:
    docker("rm", "-f", NAME)
    docker("run", "-d", "--name", NAME, "-p", f"127.0.0.1:{PORT}:6379", "redis:8-alpine", "redis-server", *MODES[mode])
    r = _redis(URL)
    r.ping()


def crash_and_restart(record: dict, downtime_s: float):
    def fault() -> None:
        record["killed_at"] = time.time()
        docker("kill", "-s", "KILL", NAME)
        time.sleep(downtime_s)
        docker("start", NAME)
        record["restarted_at"] = time.time()

    return fault


def one_run(workload, reference: set, *, crash: bool, downtime_s: float, workers: int) -> dict:
    record: dict = {}
    kw = {"broker_fault": crash_and_restart(record, downtime_s)} if crash else {}
    result = run_distributed(workload, Plan("summary", "session"), workers=workers, url=URL, **kw)
    got = {a["id"] for a in result.alerts}
    missing = reference - got
    return {
        "elapsed_s": round(result.elapsed_s, 3),
        "alerts": len(got),
        "identical": got == reference,
        "missing": len(missing),
        "extra": len(got - reference),
        "recall": round(len(reference & got) / len(reference), 4),
        "broker_restarts_seen": sum(s.get("broker_restarts", 0) for s in result.worker_stats),
        "duplicates_dropped": result.correlator.get("duplicate_alerts", 0),
        "outage_s": round(record["restarted_at"] - record["killed_at"], 2) if record else None,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--events", type=int, default=30_000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--downtime", type=float, default=2.0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    workload = generate(WorkloadSpec(events=args.events, response_bytes=500, seed=7))
    reference = {a["id"] for a in run_sequential(workload).alerts}
    report: dict = {"events": args.events, "workers": args.workers, "downtime_s": args.downtime, "reference_alerts": len(reference), "modes": {}}
    print(f"reference: {len(reference)} alerts", flush=True)
    try:
        for mode in MODES:
            clean, crashed = [], []
            for rep in range(args.reps):
                start_broker(mode)
                clean.append(one_run(workload, reference, crash=False, downtime_s=0, workers=args.workers))
                start_broker(mode)
                crashed.append(one_run(workload, reference, crash=True, downtime_s=args.downtime, workers=args.workers))
                print(f"{mode:9s} rep {rep}: clean {clean[-1]['elapsed_s']}s identical={clean[-1]['identical']} | crash {crashed[-1]['elapsed_s']}s recall={crashed[-1]['recall']} identical={crashed[-1]['identical']} seen={crashed[-1]['broker_restarts_seen']}", flush=True)
            report["modes"][mode] = {
                "clean": clean,
                "crashed": crashed,
                "clean_mean_s": round(statistics.fmean(r["elapsed_s"] for r in clean), 3),
                "crashed_mean_s": round(statistics.fmean(r["elapsed_s"] for r in crashed), 3),
                "crashed_recall_mean": round(statistics.fmean(r["recall"] for r in crashed), 4),
                "crashed_identical": sum(r["identical"] for r in crashed),
            }
    finally:
        docker("rm", "-f", NAME)
    out = Path(args.out) if args.out else RESULTS / "broker_failure.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
