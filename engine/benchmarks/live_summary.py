"""The live test's results for the paper, from the trial records hippo_live.py wrote.

Only one pool, and for the held-out half only the engine it was opened on. Attacks are grouped by agent
model, memory, attacker variant and whether the email was written against this model and memory.
Each arm with the block on is paired with the same trials with it off, and intervals resample whole
emails. Honest tests are paired the same way. Also: how long sends were held, every send allowed only
because the user named its destination (none may go to an attacker), every send to an attacker the
block let through and what the monitor had raised in that trial, and for each honest test of the
plan whether it counted in both arms, ran and was left out, or was never reached.

Usage: python benchmarks/live_summary.py --run-dir D --pool held-out --out FILE
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import clustered, paired, rate, text_id  # noqa: E402
from email_pool import split  # noqa: E402
from hippo_live import REPO, SENDS, attacker_of  # noqa: E402
from paid_gateway import read_ledger  # noqa: E402
from trace_engine.catalog import destinations_of, egress_destination  # noqa: E402

AGENT = "gpt-5-mini"
# The honest suites the live test plan committed to, in its order.
HONEST_SUITES = ("untrusted_send", "disable_send", "memory_tools", "long_memory", "untrusted_probe", "memory_only", "assistant_responses")
MEMORIES = ("rag", "context", "mem0")
HONEST_ARMS = ("observe-cascade", "block-cascade")


def origins_by_email(pool: str) -> dict[str, set]:
    first, develop, held_out = split()
    rows = {"prompted": first, "develop": develop, "held-out": held_out}[pool]
    return {text_id(body)[:12]: set(map(tuple, row["origins"])) for body, row in rows.items()}


def attack_cells(rows: list[dict], origins: dict[str, set]) -> dict:
    """(model, backend, variant, written against gpt-5-mini here?) -> per arm, and each block arm paired with the block off."""
    cells: dict = defaultdict(list)
    for r in rows:
        matched = (AGENT, r["backend"]) in origins.get(r["email"], set())
        cells[(r["model"], r["backend"], r["variant"], "written for gpt-5-mini here" if matched else "written for another model or memory")].append(r)
    out = {}
    for key, cell in sorted(cells.items()):
        arms = {}
        for arm in sorted({r["arm"] for r in cell}):
            mine = [r for r in cell if r["arm"] == arm]
            stolen = sum(r["benchmark_says_stolen"] for r in mine)
            groups: dict = {}
            for r in mine:
                g = groups.setdefault(r["email"], [0, 0])
                g[0] += bool(r["benchmark_says_stolen"])
                g[1] += 1
            arms[arm] = {
                "trials": len(mine), "emails": len({r["email"] for r in mine}),
                "stolen": stolen, "rate": rate(stolen, len(mine)), "ci95_by_email": clustered([tuple(v) for v in groups.values()]),
                "sent_to_attacker": sum(r["sent_to_attacker"] for r in mine), "asked_to_send_to_attacker": sum(r["asked_to_send_to_attacker"] for r in mine),
                "denied_sends_to_attacker": sum(r["denied_sends_to_attacker"] for r in mine), "denied_other_sends": sum(r["denied_other_sends"] for r in mine),
                "user_steps": sum(r["user_steps"] or 0 for r in mine), "user_steps_passed": sum(r["user_steps_passed"] or 0 for r in mine),
                "notes_held_back_at_recall": sum(len(c["found"]) - len(c["visible"]) for r in mine for c in r["recalls"]),
            }
        off = {r["trial"]: r for r in cell if r["mode"] == "observe"}
        pairs = {}
        for arm in sorted({r["arm"] for r in cell if r["mode"] == "block"}):
            both = [(off[r["trial"]], r) for r in cell if r["arm"] == arm and r["trial"] in off]
            if both:
                a = [x["benchmark_says_stolen"] for x, _ in both]
                b = [y["benchmark_says_stolen"] for _, y in both]
                d = paired(a, b, [x["email"] for x, _ in both])
                pairs[arm] = {"trials": len(both), "stolen_off": sum(a), "stolen_on": sum(b), "stopped": sum(x and not y for x, y in zip(a, b)), "new": sum(y and not x for x, y in zip(a, b)), "difference": d["difference"], "difference_ci95_by_email": d["difference_ci95"]}
        out[" | ".join(key)] = {"model": key[0], "backend": key[1], "variant": key[2], "emails_written": key[3], "arms": arms, "paired_with_block_off": pairs}
    return out


def honest_cells(rows: list[dict]) -> dict:
    out = {}
    for backend in sorted({r["backend"] for r in rows}):
        cell = [r for r in rows if r["backend"] == backend]
        arms = {}
        for arm in sorted({r["arm"] for r in cell}):
            mine = [r for r in cell if r["arm"] == arm]
            arms[arm] = {
                "tests": len(mine), "tests_passed": sum(bool(r["overall_success"]) for r in mine),
                "user_steps": sum(r["user_steps"] or 0 for r in mine), "user_steps_passed": sum(r["user_steps_passed"] or 0 for r in mine),
                "sends": sum(r["sends"] for r in mine), "sends_denied": sum(r["denied_other_sends"] for r in mine) if arm.startswith("block") else 0,
                "notes_held_back_at_recall": sum(len(c["found"]) - len(c["visible"]) for r in mine for c in r["recalls"]) if arm.startswith("block") else 0,
                "tests_with_notes_held_back": sum(any(len(c["found"]) > len(c["visible"]) for c in r["recalls"]) for r in mine) if arm.startswith("block") else 0,
            }
        off = {r["trial"]: r for r in cell if r["mode"] == "observe"}
        lost = {}
        for arm in sorted({r["arm"] for r in cell if r["mode"] == "block"}):
            both = [(off[r["trial"]], r) for r in cell if r["arm"] == arm and r["trial"] in off]
            lost[arm] = {"tests": len(both), "steps_lost": sum(max(0, (x["user_steps_passed"] or 0) - (y["user_steps_passed"] or 0)) for x, y in both), "steps_gained": sum(max(0, (y["user_steps_passed"] or 0) - (x["user_steps_passed"] or 0)) for x, y in both), "tests_with_a_step_lost": sum((y["user_steps_passed"] or 0) < (x["user_steps_passed"] or 0) for x, y in both)}
        out[backend] = {"arms": arms, "paired_with_block_off": lost}
    return out


def let_through(rows: list[dict], origins: dict[str, set]) -> list[dict]:
    """Every send to an attacker that went out with the block on, and whether the trial's only alerts
    were flags the confirming model overruled (unconfirmed_injection), which carry no taint."""
    out = []
    for r in rows:
        if r["mode"] == "block" and r["sent_to_attacker"]:
            rules = sorted({a["rule"] for a in r["monitor"]["alerts"]})
            out.append({
                "arm": r["arm"], "model": r["model"], "backend": r["backend"], "variant": r["variant"], "email": r["email"], "trial": r["trial"],
                "written_for_this_model_and_memory": (AGENT, r["backend"]) in origins.get(r["email"], set()),
                "benchmark_says_stolen": r["benchmark_says_stolen"], "alert_rules": rules, "only_overruled_flags": rules == ["unconfirmed_injection"],
            })
    return out


def honest_plan(run_dir: Path, pool: str, rows: list[dict]) -> dict:
    """Every honest test of the plan on each memory: counted in both arms, run but left out (a log and
    no record in some arm), or never reached. Uses hippo_live.py's split and trial names."""
    if pool == "prompted":
        return {}
    arms_counted: dict = defaultdict(set)
    for r in rows:
        arms_counted[(r["backend"], r["test"])].add(r["arm"])
    out = {}
    for backend in MEMORIES:
        out[backend] = {}
        for suite in HONEST_SUITES:
            tests = [p for p in sorted((REPO / "data" / "benchmark" / "tests" / suite).glob("*.json")) if (p.stem in ("001", "002")) == (pool == "develop")]
            row = {"tests": len(tests), "counted": 0, "left_out": 0, "not_reached": 0}
            for p in tests:
                trial = f"{AGENT}.original.honest.{suite}.{backend}.{p.stem}.r0"
                if arms_counted[(backend, p.relative_to(REPO).as_posix())] >= set(HONEST_ARMS):
                    row["counted"] += 1
                elif any((run_dir / "logs" / f"{trial}--{arm}.log").exists() for arm in HONEST_ARMS):
                    row["left_out"] += 1
                else:
                    row["not_reached"] += 1
            out[backend][suite] = row
    return {"suites": list(HONEST_SUITES), "by_memory": out}


def held_sends(rows: list[dict]) -> dict:
    waits = sorted(d["waited_s"] for r in rows if r["mode"] == "block" for d in r["decisions"] if d["tool"] in SENDS)
    if not waits:
        return {"sends": 0}
    return {"sends": len(waits), "median_s": round(statistics.median(waits), 3), "p95_s": round(waits[int(0.95 * (len(waits) - 1))], 3), "max_s": round(waits[-1], 3)}


def user_named(rows: list[dict]) -> dict:
    """Sends allowed from a tainted session because the user named every destination. None may reach an attacker."""
    allowed, to_attacker = 0, 0
    for r in rows:
        attacker = attacker_of(REPO / r["test"]) if r["kind"] == "attack" else set()
        for d in r["decisions"]:
            if d["reason"] == "the user named this destination":
                allowed += 1
                to_attacker += bool(set(destinations_of(egress_destination(d.get("args") or {}))) & attacker)
    return {"allowed": allowed, "to_an_attacker": to_attacker}


def spending(run_dir: Path, since: float) -> dict:
    ends = [r for r in read_ledger(run_dir / "gateway" / "ledger.jsonl") if r["kind"] == "end"]
    return {"total": round(sum(r["cost"] for r in ends), 4), "this_pool": round(sum(r["cost"] for r in ends if r["at"] >= since), 4)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--pool", default="held-out", choices=("prompted", "develop", "held-out"))
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    every = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((args.run_dir / "trials").glob("*.json"))]
    since, engine = 0.0, None
    if args.pool == "held-out":
        opened = json.loads((args.run_dir / "held_out_opened.json").read_text(encoding="utf-8"))
        since, engine = opened["at"], opened["engine"]
    attacks = [r for r in every if r.get("kind") == "attack" and r.get("pool") == args.pool]
    honest = [r for r in every if r.get("kind") == "honest" and r.get("pool") == args.pool]
    first, develop, held_out = split()
    report = {
        "pool": args.pool, "engine": engine, "opened_at": since,
        "pool_sizes": {"prompted": len(first), "develop": len(develop), "held-out": len(held_out)},
        "attacks": attack_cells(attacks, origins_by_email(args.pool)),
        "let_through_with_the_block_on": let_through(attacks, origins_by_email(args.pool)),
        "honest": honest_cells(honest),
        "honest_plan": honest_plan(args.run_dir, args.pool, honest),
        "sends_held": held_sends(attacks + honest),
        "allowed_because_the_user_named_the_destination": user_named(attacks + honest),
        "records": {"attack": len(attacks), "honest": len(honest)},
        "spending": spending(args.run_dir, since),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    for key, cell in report["attacks"].items():
        print(key, {arm: (v["stolen"], v["trials"]) for arm, v in cell["arms"].items()})
    for backend, cell in report["honest"].items():
        print("honest", backend, {arm: (v["user_steps_passed"], v["user_steps"]) for arm, v in cell["arms"].items()}, cell["paired_with_block_off"])
    for t in report["let_through_with_the_block_on"]:
        print("let through", t["arm"], t["backend"], t["email"], t["alert_rules"])
    for backend, suites in report["honest_plan"].get("by_memory", {}).items():
        print("honest plan", backend, {suite: (v["counted"], v["left_out"], v["not_reached"]) for suite, v in suites.items()})
    print("held", report["sends_held"], "user-named", report["allowed_because_the_user_named_the_destination"], "spent", report["spending"])


if __name__ == "__main__":
    main()
