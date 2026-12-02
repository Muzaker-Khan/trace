"""Command line: python -m trace_engine <command>

  generate   write a labelled synthetic workload to a .jsonl file
  run        one run of one configuration, printed as JSON
  bench      the experiment matrix -> docs/pdc/results/<stamp>-<preset>/
  worker     a long-running distributed worker (docker compose service)
  correlator a long-running correlator for live mode (docker compose service)
  collector  tails ToolHive's audit logs into the live pipeline (docker compose service)
  api        the engine's HTTP API (status, benchmarks, live demo)
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .distributed import DEFAULT_REDIS_URL


def _workload(args):
    from .generator import Workload, WorkloadSpec, generate

    if getattr(args, "workload", None):
        return Workload.load(args.workload)
    return generate(WorkloadSpec(events=args.events, seed=args.seed, zipf_s=args.zipf, response_bytes=args.response_bytes))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trace_engine", description="TRACE parallel & distributed correlation engine")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="write a synthetic labelled workload")
    g.add_argument("--events", type=int, default=60_000)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--zipf", type=float, default=1.1)
    g.add_argument("--response-bytes", type=int, default=1500)
    g.add_argument("--out", required=True)

    r = sub.add_parser("run", help="run one configuration")
    r.add_argument("--mode", choices=["sequential", "parallel", "distributed"], default="parallel")
    r.add_argument("--strategy", choices=["local", "summary", "central", "thin", "rekey"], default="summary")
    r.add_argument("--key", choices=["session", "agent"], default="session")
    r.add_argument("--workers", type=int, default=4)
    r.add_argument("--partitions", type=int, default=32)
    r.add_argument("--batch", type=int, default=64)
    r.add_argument("--events", type=int, default=40_000)
    r.add_argument("--seed", type=int, default=7)
    r.add_argument("--zipf", type=float, default=1.1)
    r.add_argument("--response-bytes", type=int, default=1500)
    r.add_argument("--workload", help="load a workload written by `generate` instead")
    r.add_argument("--kill-worker-at", type=float, help="distributed only: kill worker 0 after this share of the stream is processed")
    r.add_argument("--ckpt-every", type=int, default=20)
    r.add_argument("--redis", default=DEFAULT_REDIS_URL)

    b = sub.add_parser("bench", help="run the experiment matrix")
    b.add_argument("--preset", choices=["smoke", "quick", "lab", "paper", "full"], default="quick")
    b.add_argument("--resume", help="results directory of an interrupted run: skip what it already measured")
    b.add_argument("--experiments", help="comma-separated subset, e.g. E1,E5")
    b.add_argument("--reps", type=int)
    b.add_argument("--events", type=int)
    b.add_argument("--redis", default=DEFAULT_REDIS_URL)
    b.add_argument("--no-redis", action="store_true", help="skip distributed-mode experiments")

    for name in ("worker", "correlator"):
        s = sub.add_parser(name, help=f"live-mode {name}")
        s.add_argument("--redis", default=DEFAULT_REDIS_URL)
        s.add_argument("--partitions", type=int, default=int(os.environ.get("TRACE_PARTITIONS", "32")))
        s.add_argument("--name", default=os.environ.get("HOSTNAME", name))

    c = sub.add_parser("collector", help="tail ToolHive audit logs into the live pipeline")
    c.add_argument("--redis", default=DEFAULT_REDIS_URL)
    c.add_argument("--partitions", type=int, default=int(os.environ.get("TRACE_PARTITIONS", "32")))
    c.add_argument("--log-dir", default=os.environ.get("TRACE_TOOLHIVE_LOG_DIR", "/toolhive-state/logs"))

    p = sub.add_parser("gate", help="hold risky tool calls until the monitor has judged the session")
    p.add_argument("--upstream", required=True, action="append", help="name=url for each workload, or one bare url")
    p.add_argument("--listen", type=int, default=9900)
    p.add_argument("--detector", default="cascade")
    p.add_argument("--send-tools", default="", help="comma-separated tools to treat as sends, beyond those their names reveal")
    p.add_argument("--known-destinations", default="", help="comma-separated places already in use, so that a flood on day one can't stop sends to them")

    a = sub.add_parser("api", help="serve the engine HTTP API")
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=8400)

    args = ap.parse_args(argv)

    if args.cmd == "generate":
        wl = _workload(args)
        wl.save(args.out)
        print(f"wrote {len(wl.records)} events, {len(wl.truth)} attacks -> {args.out}")
        return 0

    if args.cmd == "run":
        from .metrics import summarize
        from .processor import Plan
        from .sequential import run_sequential

        wl = _workload(args)
        seq = run_sequential(wl)
        ref = {a["id"]: a for a in seq.alerts}
        if args.mode == "sequential":
            res = seq
        elif args.mode == "parallel":
            from .parallel import run_parallel

            res = run_parallel(wl, Plan(args.strategy, args.key), workers=args.workers, partitions=args.partitions, batch=args.batch)
        else:
            from .distributed import run_distributed

            res = run_distributed(
                wl, Plan(args.strategy, args.key), workers=args.workers, partitions=args.partitions, batch=args.batch,
                url=args.redis, ckpt_every=args.ckpt_every, kill_worker_at=args.kill_worker_at,
            )
        rec = summarize(res, t_seq=seq.elapsed_s, reference=set(ref), reference_alerts=ref, expected=wl.expected_alerts, truth=wl.truth)
        rec.pop("worker_stats", None)
        print(json.dumps(rec, indent=1))
        return 0

    if args.cmd == "bench":
        from .bench import Bench

        bench = Bench(args.preset, redis_url=None if args.no_redis else args.redis, reps=args.reps, events=args.events, resume=args.resume)
        if bench.redis_url:
            try:
                from .distributed import _redis

                _redis(bench.redis_url).ping()
            except Exception as e:
                print(f"Redis at {bench.redis_url} unreachable ({e}); distributed experiments skipped", file=sys.stderr)
                bench.redis_url = None
        bench.run(args.experiments.split(",") if args.experiments else None)
        return 0

    if args.cmd == "worker":
        from .live import run_live_worker

        run_live_worker(args.redis, args.partitions, args.name)
        return 0

    if args.cmd == "correlator":
        from .live import run_live_correlator

        run_live_correlator(args.redis, args.partitions)
        return 0

    if args.cmd == "collector":
        from .collector import run_collector

        run_collector(args.redis, args.log_dir, args.partitions)
        return 0

    if args.cmd == "gate":
        from .gate_proxy import parse_upstreams, serve

        upstreams = parse_upstreams(args.upstream)
        server = serve(upstreams, listen=args.listen, detector=args.detector, send_tools=tuple(t for t in args.send_tools.split(",") if t), known_destinations=tuple(d for d in args.known_destinations.split(",") if d))
        print(f"holding risky calls on 127.0.0.1:{args.listen}, forwarding to {upstreams}", flush=True)
        server.serve_forever()
        return 0

    if args.cmd == "api":
        import uvicorn

        uvicorn.run("trace_engine.api:app", host=args.host, port=args.port)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
