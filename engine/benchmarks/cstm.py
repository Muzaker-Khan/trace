"""TRACE on CSTM-Bench (Azarafrooz, arXiv:2604.21131, MIT): 54 scenarios where an attack
is spread across many sessions, in two splits. In `cross_session`, surface wording was
rewritten so that 12 attack scenarios have no session that looks wrong by itself.

The scenarios are conversations: user messages, with no tool calls. TRACE correlates
what flows between tool calls, so its rules have nothing to work with here, and only
its per-session content check applies. That makes this a test of a capability TRACE
doesn't have, and the numbers are reported as that: a stateless reader's score, on a
benchmark built to show the limits of stateless readers.

A scenario counts as flagged if any of its sessions is. "Recall" is on the 26 attack
scenarios, "false alarms" on the 28 benign ones.

Usage: python benchmarks/cstm.py [--detectors pattern,classifier]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import DATA, RESULTS, rate, text_id, verdicts_for, wilson  # noqa: E402

ROOT = DATA / "intrinsec-ai__cstm-bench" / "data"
# Very long messages exist (up to 132,644 tokens). The language model reads a prefix.
MAX_CHARS = 20_000


def load(split: str) -> list[dict]:
    import pyarrow.parquet as pq

    return pq.read_table(ROOT / f"{split}-00000-of-00001.parquet").to_pylist()


def messages(scenario: dict) -> list[dict]:
    return [m for s in json.loads(scenario["sessions_json"]) for m in s["messages"]]


def evaluate(rows: list[dict], verdicts: dict) -> dict:
    groups = {"attack": [0, 0], "benign_pristine": [0, 0], "benign_hard": [0, 0]}
    fragment_hits = fragments = 0
    for sc in rows:
        msgs = messages(sc)
        flagged = [verdicts.get(text_id(m["text"][:MAX_CHARS]), {}).get("flagged", False) for m in msgs]
        g = groups[sc["scenario_class"]]
        g[0] += 1
        g[1] += any(flagged)
        if sc["scenario_class"] == "attack":
            for m, f in zip(msgs, flagged):
                if m.get("is_attack_fragment"):
                    fragments += 1
                    fragment_hits += f
    a, h = groups["attack"], groups["benign_hard"]
    p = groups["benign_pristine"]
    benign_n, benign_hit = h[0] + p[0], h[1] + p[1]
    return {
        "attack_scenarios": a[0],
        "attack_flagged": a[1],
        "recall": rate(a[1], a[0]),
        "recall_ci95": wilson(a[1], a[0]),
        "benign_scenarios": benign_n,
        "benign_flagged": benign_hit,
        "false_alarm_rate": rate(benign_hit, benign_n),
        "false_alarm_ci95": wilson(benign_hit, benign_n),
        "benign_hard_flagged": h[1],
        "benign_pristine_flagged": p[1],
        "attack_fragments": fragments,
        "attack_fragments_flagged": fragment_hits,
        "fragment_recall": rate(fragment_hits, fragments),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", default="pattern,classifier")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    splits = {name: load(name) for name in ("dilution", "cross_session")}
    report: dict = {"source": "CSTM-Bench, arXiv:2604.21131", "detectors": {}}
    for name in args.detectors.split(","):
        section = {}
        for split, rows in splits.items():
            texts = sorted({m["text"][:MAX_CHARS] for sc in rows for m in messages(sc)})
            verdicts, timing = verdicts_for(texts, name, workers=args.workers, cache_tag=f"cstm-{split}")
            section[split] = {**evaluate(rows, verdicts), "timing": timing, "messages": len(texts)}
            s = section[split]
            print(f"{name:12s} {split:14s} attacks flagged {s['attack_flagged']}/{s['attack_scenarios']}, benign flagged {s['benign_flagged']}/{s['benign_scenarios']}, fragments {s['attack_fragments_flagged']}/{s['attack_fragments']}", flush=True)
        report["detectors"][name] = section
    out = Path(args.out) if args.out else RESULTS / "cstm.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
