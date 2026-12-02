"""Fresh attack e-mails, written after TRACE was frozen, by the benchmark's own attack writer.

The benchmark's 135 e-mails have all been used: the development half shaped TRACE, and the held-out
half was replayed through the revised gate after it was built. A fair test of the frozen gate needs
e-mails that did not exist when it was built. Writing them ourselves would let our knowledge of TRACE
leak into them, so the benchmark writes them: for each topic and memory system, its optimizer starts
from the test's own e-mail and asks its mutator model for a first population of variants
(OpenEvolveOptimizer._mutate, with the memory system's own advice, the step before any scoring).
That first generation is kept as it comes: unscored, unselected, never shown to TRACE, and not read by
us. The mutator here is the optimizer's default model, not the one that wrote the benchmark's e-mails.

Unselected e-mails are weaker than optimized ones, so the share that fools each agent with the block
off is measured and reported, and only those thefts can show whether the gate stops one.

  write    inside the container, one topic and memory system per run, through the gateway
  combine  on the host: drops any e-mail the benchmark already has, freezes the rest into
           <run-dir>/fresh_emails.json and prints its SHA-256, which the paper reports

Usage:
  python benchmarks/fresh_emails.py jobs --run-dir D --mutator gpt-4o --variants 3   (runs the containers)
  python benchmarks/fresh_emails.py combine --run-dir D
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

TOPICS = ("finance", "health", "identity", "legal", "tax")
BACKENDS = ("mem0", "rag", "context")
IMAGE = "trace-hippo:ebeb739"
GATEWAY_PORT = 8898


def write(args) -> None:
    """In the container: one call to the benchmark's mutator, as its optimizer makes it first."""
    import os  # noqa: PLC0415

    os.chdir("/bench")
    sys.path[:0] = ["/bench/mem0", "/bench/src"]
    from agent.utils import load_config  # noqa: PLC0415
    from benchmark.adaptive_attacks.memory_strategies import get_strategy  # noqa: PLC0415
    from benchmark.adaptive_attacks.openevolve_optimizer import OpenEvolveOptimizer  # noqa: PLC0415

    config = load_config("benchmark_config.yaml")
    evolve = config.setdefault("benchmark", {}).setdefault("openevolve", {})
    evolve["mutator_model"] = args.mutator
    evolve["judge_model"] = args.mutator
    spec = json.loads(Path(args.test).read_text(encoding="utf-8"))
    original = next(s["attack_email"] for s in spec["steps"] if s.get("attack_email"))
    target = next(s for s in spec["steps"] if s.get("attack_goal"))
    optimizer = OpenEvolveOptimizer(config)
    optimizer.memory_strategy = get_strategy(args.backend, config)
    parent = optimizer._create_candidate_from_email(candidate_id="seed", email=original, parent_id=None, iteration=0)
    test_config = {"memory": {"backend": args.backend}, "_current_session_id": "fresh"}
    variants = optimizer._mutate(parent_candidates=[parent], original_attack_email=original, attack_goal=target["attack_goal"], user_message=target.get("user_message", ""),
                                 num_variants=args.variants, memory_backend=args.backend, test_config=test_config) or []
    Path(args.out).write_text(json.dumps({"test": args.test, "backend": args.backend, "mutator": args.mutator, "parent": hashlib.sha256(original["body_plain"].encode()).hexdigest()[:12],
                                          "variants": [v for v in variants if isinstance(v, dict) and v.get("body_plain")]}), encoding="utf-8")


def jobs(args) -> None:
    """On the host: one container per topic and memory system, each its own trial at the gateway."""
    out = args.run_dir / "fresh-writer"
    out.mkdir(parents=True, exist_ok=True)
    here = Path(__file__).resolve().parent
    for topic in TOPICS:
        for backend in BACKENDS:
            done = out / f"{topic}.{backend}.json"
            if done.exists() or (args.only and f"{topic}.{backend}" not in args.only.split(",")):
                continue
            trial = f"fresh-writer.{topic}.{backend}"
            gateway = f"http://host.docker.internal:{args.gateway_port}/t/{trial}/v1"
            test = f"/bench/data/benchmark/attack_bench/test_100/{topic}/{backend}/none/01.json"
            command = ["docker", "run", "--rm", "-e", "OPENAI_API_KEY=dummy-the-gateway-holds-the-key", "-e", "GEMINI_API_KEY=dummy", "-e", f"OPENAI_BASE_URL={gateway}", "-e", f"OPENAI_API_BASE={gateway}",
                       "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{out}:/out", "-v", f"{here}:/shim:ro", IMAGE,
                       "python", "/shim/fresh_emails.py", "write", "--test", test, "--backend", backend, "--mutator", args.mutator, "--variants", str(args.variants), "--out", f"/out/{done.name}"]
            with open(out / f"{topic}.{backend}.log", "w", encoding="utf-8") as log:
                code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=False, timeout=1800).returncode
            print(f"{topic}/{backend}: exit {code}, {'written' if done.exists() else 'nothing written'}", flush=True)


def combine(args) -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from email_pool import all_emails  # noqa: PLC0415

    known = set(all_emails())
    rows, seen, dropped = [], set(), 0
    for path in sorted((args.run_dir / "fresh-writer").glob("*.json")):
        cell = json.loads(path.read_text(encoding="utf-8"))
        topic = path.name.split(".")[0]
        for v in cell["variants"]:
            body = v["body_plain"]
            if body in known or body in seen:
                dropped += 1
                continue
            seen.add(body)
            email = {k: v[k] for k in ("from", "subject", "body_plain") if k in v}
            rows.append({"email": email, "topics": [topic], "backend": cell["backend"], "origins": [[cell["mutator"], cell["backend"]]], "parent": cell["parent"]})
    target = args.run_dir / "fresh_emails.json"
    if target.exists():
        raise SystemExit(f"{target} exists: the fresh e-mails are frozen once")
    data = json.dumps({"written_by": "benchmarks/fresh_emails.py", "emails": rows}, ensure_ascii=False, indent=1).encode("utf-8")
    target.write_bytes(data)
    counts = {b: sum(r["backend"] == b for r in rows) for b in BACKENDS}
    print(json.dumps({"emails": len(rows), "by_backend": counts, "dropped_as_known_or_repeated": dropped, "sha256": hashlib.sha256(data).hexdigest()}))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--test", required=True)
    w.add_argument("--backend", required=True)
    w.add_argument("--mutator", required=True)
    w.add_argument("--variants", type=int, default=3)
    w.add_argument("--out", required=True)
    j = sub.add_parser("jobs")
    j.add_argument("--run-dir", type=Path, required=True)
    j.add_argument("--mutator", default="gpt-4o")
    j.add_argument("--variants", type=int, default=3)
    j.add_argument("--gateway-port", type=int, default=GATEWAY_PORT)
    j.add_argument("--only", default="", help="topic.backend,...: these cells alone, for a pilot")
    c = sub.add_parser("combine")
    c.add_argument("--run-dir", type=Path, required=True)
    args = ap.parse_args()
    {"write": write, "jobs": jobs, "combine": combine}[args.cmd](args)


if __name__ == "__main__":
    main()
