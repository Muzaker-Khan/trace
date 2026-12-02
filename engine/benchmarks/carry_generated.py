"""The carry rule on generated traffic: how many taint chains it still follows.

The generator writes every note in fresh words, so no note repeats the output it came after, and
the carry rule can only lose chains here. This is the same workload as the timing run's baseline
(30,000 events, seed 7), run once with taint following whole sessions and once with the carry
rule, and scored against the generator's answer key. It measures the cost of the rule on chains
across sessions, agents and hops, not how it fares on real notes (see note_repeats.py).

Usage: python benchmarks/carry_generated.py [--words 5]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import RESULTS  # noqa: E402
from trace_engine.generator import WorkloadSpec, generate  # noqa: E402
from trace_engine.metrics import summarize  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402

SPEC = {"seed": 7, "events": 30_000, "agents": 2000, "zipf_s": 1.1, "attack_rate": 0.03, "response_bytes": 1500, "disorder_s": 2.0, "sessions_per_s": 40.0, "near_miss_rate": 0.05, "attack_mix": "extended", "delay_min_s": 60.0, "delay_max_s": 600.0, "evasive_rate": 0.0, "named_rate": 0.5}
TAINT_RULES = ("taint_propagation_exfiltration", "cross_session_exfiltration")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--words", type=int, default=5)
    args = ap.parse_args()
    wl = generate(WorkloadSpec(**SPEC))
    report: dict = {"workload": SPEC, "carry_words": args.words, "runs": {}}
    for label, words in (("session", 0), ("carry", args.words)):
        run = run_sequential(wl, plan=Plan("summary", "global", carry_words=words))
        rec = summarize(run, t_seq=None, reference=None, reference_alerts=None, expected=wl.expected_alerts, truth=wl.truth)
        rules = rec["accuracy"]["rules"]
        report["runs"][label] = {rule: rules[rule] for rule in TAINT_RULES if rule in rules}
        report["runs"][label]["unexpected_alerts"] = rec["accuracy"].get("unexpected_alerts")
        print(label, json.dumps(report["runs"][label]), flush=True)
    out = RESULTS / "carry_generated.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
