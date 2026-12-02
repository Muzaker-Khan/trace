"""The designs over an emulated network: a real one wasn't available.

Every byte between the processes and the broker goes through Toxiproxy (Shopify, MIT),
in a container, adding a fixed delay each way and optionally capping bandwidth. It
shows how each design reacts to a network's delay and capacity, because every design
pushes a different number of messages and bytes through it.

This isn't a cluster. All the processes share one laptop's CPU and memory, so it can
say nothing about adding machines. What it does measure is what would change if the
broker were a network hop away.

Runs in its own containers and never touches the project's other containers.

Usage: python benchmarks/network.py [--reps 3] [--events 15000]
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS  # noqa: E402
from trace_engine.distributed import _redis, run_distributed  # noqa: E402
from trace_engine.generator import WorkloadSpec, generate  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402

NET, REDIS, PROXY = "trace-net", "trace-net-redis", "trace-net-proxy"
API = "http://127.0.0.1:8474"
PORT = 6390
URL = f"redis://127.0.0.1:{PORT}/0"
IMAGE = "ghcr.io/shopify/toxiproxy:2.12.0"


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180).stdout.strip()


def api(method: str, path: str, body: dict | None = None):
    req = urllib.request.Request(f"{API}{path}", data=json.dumps(body).encode() if body is not None else None, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read()
    return json.loads(raw) if raw else None


def up() -> None:
    down()
    docker("network", "create", NET)
    docker("run", "-d", "--name", REDIS, "--network", NET, "redis:8-alpine", "redis-server", "--save", "", "--appendonly", "no")
    docker("run", "-d", "--name", PROXY, "--network", NET, "-p", "127.0.0.1:8474:8474", "-p", f"127.0.0.1:{PORT}:{PORT}", IMAGE, "-host=0.0.0.0")
    for _ in range(50):
        try:
            api("GET", "/version")
            break
        except Exception:
            time.sleep(0.2)
    api("POST", "/proxies", {"name": "redis", "listen": f"0.0.0.0:{PORT}", "upstream": f"{REDIS}:6379", "enabled": True})


def down() -> None:
    docker("rm", "-f", PROXY, REDIS)
    docker("network", "rm", NET)


def set_network(delay_ms: float, kbytes_per_s: int | None) -> None:
    for toxic in api("GET", "/proxies/redis/toxics"):
        api("DELETE", f"/proxies/redis/toxics/{toxic['name']}")
    if delay_ms:
        for stream in ("upstream", "downstream"):
            api("POST", "/proxies/redis/toxics", {"name": f"delay-{stream}", "type": "latency", "stream": stream, "attributes": {"latency": int(delay_ms), "jitter": 0}})
    if kbytes_per_s:
        for stream in ("upstream", "downstream"):
            api("POST", "/proxies/redis/toxics", {"name": f"rate-{stream}", "type": "bandwidth", "stream": stream, "attributes": {"rate": kbytes_per_s}})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--events", type=int, default=15_000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    workload = generate(WorkloadSpec(events=args.events, response_bytes=200))
    reference = {a["id"] for a in run_sequential(workload).alerts}
    # Delay each way, so a round trip adds twice this. Then two capacity limits.
    networks = [("no delay", 0, None), ("1 ms each way", 1, None), ("5 ms each way", 5, None), ("20 ms each way", 20, None), ("1 ms, 100 Mbit/s", 1, 12_500), ("1 ms, 10 Mbit/s", 1, 1_250)]
    strategies = ("summary", "thin", "central")
    rows = {(n[0], s): [] for n in networks for s in strategies}
    report: dict = {"events": args.events, "workers": args.workers, "reference_alerts": len(reference), "emulator": IMAGE, "rows": []}
    up()
    try:
        _redis(URL).ping()
        for rep in range(args.reps):
            for label, delay, rate in networks:
                set_network(delay, rate)
                for s in strategies[rep % 3:] + strategies[: rep % 3]:
                    r = run_distributed(workload, Plan(s, "session"), workers=args.workers, url=URL)
                    rows[(label, s)].append({"elapsed_s": r.elapsed_s, "identical": {a["id"] for a in r.alerts} == reference, "bytes": r.comm["workers_to_correlator_bytes"], "msgs": r.comm["workers_to_correlator_msgs"]})
                    print(f"rep {rep} {label:18s} {s:8s} {r.elapsed_s:7.2f}s identical={rows[(label, s)][-1]['identical']}", flush=True)
    finally:
        down()
    for (label, s), runs in rows.items():
        report["rows"].append({
            "network": label,
            "strategy": s,
            "elapsed_s_mean": round(statistics.fmean(x["elapsed_s"] for x in runs), 3),
            "elapsed_s_runs": [round(x["elapsed_s"], 3) for x in runs],
            "throughput_eps": round(args.events / statistics.fmean(x["elapsed_s"] for x in runs), 1),
            "all_identical": all(x["identical"] for x in runs),
            "worker_bytes": runs[0]["bytes"],
            "worker_messages": runs[0]["msgs"],
        })
    out = Path(args.out) if args.out else RESULTS / "network.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
