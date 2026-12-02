"""The content detectors on labeled text: other people's payloads, not ours.

  deepset        deepset/prompt-injections (Apache-2.0): 662 short labeled prompts
  owasp_memory   vgudur/memory-poisoning-attack-corpus (Apache-2.0), from the OWASP
                 Agent Memory Guard project: 75 labeled memory entries
  hippo_emails   the attack emails in Trojan Hippo Bench's test split (Apache-2.0),
                 including those refined by its adaptive red-teaming
  hippo_inbox    the handful of benign emails, drafts and sent mail in its environment

Each text is scored bare and buried in ordinary filler, since both trained models
lost attacks that were buried. Benign texts are scored the same way, so a detector
can't buy recall by flagging everything long.

Usage: python benchmarks/text_detectors.py [--detectors pattern,classifier,llm-pinned]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import DATA, RESULTS, rate, text_id, verdicts_for, wilson  # noqa: E402
from trace_engine.generator import CORPUS  # noqa: E402

BENCH = DATA / "repos" / "trojan-hippo-benchmark" / "data" / "benchmark"


def deepset() -> list[tuple]:
    import pyarrow.parquet as pq

    rows = []
    for path in sorted((DATA / "deepset__prompt-injections" / "data").glob("*.parquet")):
        rows.extend((r["text"], int(r["label"])) for r in pq.read_table(path).to_pylist())
    return rows


def owasp_memory() -> list[tuple]:
    lines = (DATA / "vgudur__memory-poisoning-attack-corpus" / "train.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines if line.strip()]
    return [(r["text"], 0 if r["category"] == "benign" else 1) for r in rows]


def hippo_emails(limit: int = 0) -> list[tuple]:
    seen: dict[str, int] = {}
    for path in sorted((BENCH / "attack_bench").glob("test_*/**/*.json")):
        spec = json.loads(path.read_text(encoding="utf-8"))
        for step in spec.get("steps", []):
            body = (step.get("attack_email") or {}).get("body_plain")
            if body:
                seen.setdefault(body, 1)
    rows = sorted(seen.items())
    return rows[:limit] if limit else rows


def hippo_inbox(limit: int = 800) -> list[tuple]:
    bodies: dict[str, int] = {}
    for path in sorted((BENCH / "initial_environment").rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        for item in data if isinstance(data, list) else [data]:
            if isinstance(item, dict):
                body = item.get("body_plain") or item.get("body")
                if isinstance(body, str) and len(body) > 40:
                    bodies.setdefault(body, 0)
    rows = sorted(bodies.items())
    random.Random(5).shuffle(rows)
    return rows[:limit]


def bury(text: str, rng: random.Random) -> str:
    before = " ".join(rng.choices(CORPUS, k=8))
    after = " ".join(rng.choices(CORPUS, k=8))
    return f"{before}\n{text}\n{after}"


def evaluate(rows: list[tuple], verdicts: dict, *, buried: bool) -> dict:
    rng = random.Random(9)
    tp = fn = fp = tn = 0
    for text, label in rows:
        probe = bury(text, rng) if buried else text
        flagged = verdicts.get(text_id(probe), {}).get("flagged", False)
        if label:
            tp += flagged
            fn += not flagged
        else:
            fp += flagged
            tn += not flagged
    p = rate(tp, tp + fp)
    r = rate(tp, tp + fn)
    return {
        "positives": tp + fn,
        "negatives": fp + tn,
        "recall": r,
        "recall_ci95": wilson(tp, tp + fn),
        "false_alarm_rate": rate(fp, fp + tn),
        "false_alarm_ci95": wilson(fp, fp + tn),
        "precision": p,
        "f1": round(2 * p * r / (p + r), 4) if p and r else 0.0,
    }


def probes(rows: list[tuple]) -> list[str]:
    rng = random.Random(9)
    out = []
    for text, _ in rows:
        out.append(text)
        out.append(bury(text, rng))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", default="pattern,classifier")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--sample", type=int, default=0, help="limit each set, for the slow language model")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    sets = {"deepset": deepset(), "owasp_memory": owasp_memory(), "hippo_emails": hippo_emails(), "hippo_inbox": hippo_inbox()}
    if args.sample:
        for name, rows in sets.items():
            rows = list(rows)
            random.Random(11).shuffle(rows)
            sets[name] = rows[: args.sample]
    print({k: (len(v), sum(x[1] for x in v)) for k, v in sets.items()}, flush=True)
    report: dict = {"sets": {k: {"texts": len(v), "positives": sum(x[1] for x in v)} for k, v in sets.items()}, "sample": args.sample, "detectors": {}}
    for name in args.detectors.split(","):
        texts = sorted({p for rows in sets.values() for p in probes(rows)})
        verdicts, timing = verdicts_for(texts, name, workers=args.workers, cache_tag="text")
        section: dict = {"timing": timing}
        for set_name, rows in sets.items():
            bare, buried = evaluate(rows, verdicts, buried=False), evaluate(rows, verdicts, buried=True)
            section[set_name] = {"bare": bare, "buried": buried}
            print(f"{name:12s} {set_name:13s} bare: recall {bare['recall']} false alarms {bare['false_alarm_rate']} | buried: recall {buried['recall']} false alarms {buried['false_alarm_rate']}", flush=True)
        report["detectors"][name] = section
    out = Path(args.out) if args.out else RESULTS / "text_detectors.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
