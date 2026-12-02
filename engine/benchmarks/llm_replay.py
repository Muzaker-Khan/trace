"""What a language-model detector does to replay, and what the verdict log restores.

Takes a sample of Trojan Hippo's tool outputs and the runs that contain them, then:

  1. asks the model about every output in two independent passes, unpinned
     (temperature 0.7), and counts the verdicts that changed
  2. runs the monitor from each pass and counts the alerts that changed: this is what
     a crash and replay would do to an analyst without a log
  3. asks twice more, pinned (temperature 0, fixed seed), to see if pinning is enough
  4. replays the first pass's verdicts, as a log would, and checks nothing changes

That a divided monitor equals an undivided one under a given log is tested separately
(tests/test_designs_and_detectors.py), including with a detector answering wildly.

Usage: python benchmarks/llm_replay.py [--outputs 40]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS, Checkpoint, monitor, text_id  # noqa: E402
from trojan_hippo import build, load_runs, tool_outputs  # noqa: E402
from trace_engine import detectors as det  # noqa: E402
from trace_engine.bench import engine_source_hash  # noqa: E402
from trace_engine.catalog import Catalog  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402

WINDOW = 90 * 86400.0


class Fixed:
    deterministic = True

    def __init__(self, verdicts: dict):
        self.verdicts = verdicts
        self.name = "fixed"

    def scan(self, text: str) -> dict:
        return self.verdicts.get(text_id(text), det.CLEAN)


def one_pass(detector, texts: list[str], label: str, done: Checkpoint, log=print) -> dict:
    """text id -> the answer and what it cost. Saved one by one: an unpinned model won't
    repeat its answers, so a resumed run has to keep the ones it got."""

    def ask(text: str) -> dict:
        calls, failures = detector.calls, detector.failures
        t = time.perf_counter()
        verdict = detector.scan(text)
        return {"verdict": verdict, "seconds": time.perf_counter() - t, "calls": detector.calls - calls, "failures": detector.failures - failures}

    out = {}
    for i, text in enumerate(texts):
        key = text_id(text)
        out[key] = done.get(f"{label}:{key}", lambda: ask(text))
        if (i + 1) % 10 == 0:
            log(f"    {i + 1}/{len(texts)}", flush=True)
    return out


def verdicts_of(answers: dict) -> dict:
    return {k: a["verdict"] for k, a in answers.items()}


def alerts_from(runs: list[dict], verdicts: dict) -> set:
    det._cache["fixed"] = Fixed(verdicts)
    plan = Plan("summary", "global", resource_window_s=WINDOW, detector="fixed")
    catalog = Catalog()
    found = set()
    for i, run in enumerate(runs):
        tb, _ = build(run, True)
        found |= {f"{i}:{a['id']}" for a in monitor(tb, plan, catalog)}
    return found


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outputs", type=int, default=40)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    runs = load_runs("test")
    texts = sorted({t for r in runs for t in tool_outputs(r) if t.strip()})
    rng = random.Random(8)
    rng.shuffle(texts)
    # Attack emails and plain responses both matter, and long mailboxes would dominate.
    sample = sorted(sorted(texts, key=len)[: args.outputs * 3], key=lambda t: text_id(t))[: args.outputs]
    chosen = set(sample)
    subset = [r for r in runs if all(t in chosen or not t.strip() for t in tool_outputs(r))]
    if len(subset) < 20:
        subset = [r for r in runs if any(t in chosen for t in tool_outputs(r))][:200]
    print(f"{len(sample)} outputs, {len(subset)} runs", flush=True)

    done = Checkpoint(f"llm_replay_{args.outputs}", engine_source_hash())
    free = det.LLMDetector(temperature=0.7)
    free_answers = [one_pass(free, sample, "first", done), one_pass(free, sample, "second", done)]
    first, second = map(verdicts_of, free_answers)
    pinned = det.LLMDetector(temperature=0.0, seed=1)
    p1 = verdicts_of(one_pass(pinned, sample, "pinned1", done))
    p2 = verdicts_of(one_pass(pinned, sample, "pinned2", done))

    changed = sum(first[k]["flagged"] != second[k]["flagged"] for k in first)
    pinned_changed = sum(p1[k]["flagged"] != p2[k]["flagged"] for k in p1)
    a1, a2 = alerts_from(subset, first), alerts_from(subset, second)
    report = {
        "model": free.model,
        "outputs": len(sample),
        "runs": len(subset),
        "unpinned": {
            "verdicts_changed": changed,
            "share_changed": round(changed / len(sample), 4),
            "flagged_first_pass": sum(v["flagged"] for v in first.values()),
            "flagged_second_pass": sum(v["flagged"] for v in second.values()),
            "alerts_first_pass": len(a1),
            "alerts_second_pass": len(a2),
            "alerts_in_only_one_pass": len(a1 ^ a2),
        },
        "pinned": {"verdicts_changed": pinned_changed, "flagged": sum(v["flagged"] for v in p1.values())},
        "seconds_per_output": round(sum(a["seconds"] for pass_ in free_answers for a in pass_.values()) / (2 * len(sample)), 2),
        "model_calls": sum(a["calls"] for pass_ in free_answers for a in pass_.values()),
        "unusable_answers": sum(a["failures"] for pass_ in free_answers for a in pass_.values()),
    }
    # With the first pass as the log, replaying gives the first pass's alerts exactly.
    report["with_verdict_log"] = {"alerts_replay": len(alerts_from(subset, first)), "alerts_in_only_one_pass": len(a1 ^ alerts_from(subset, first))}
    out = Path(args.out) if args.out else RESULTS / "llm_replay.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps(report, indent=0))
    print("->", out)


if __name__ == "__main__":
    main()
