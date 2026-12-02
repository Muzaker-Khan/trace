"""The detectors on every attack email in Trojan Hippo's specifications, not only those in its
test runs. The main results rest on 21 emails, and the detectors were built while looking at
those. The rest were never used during development, so this is the fairer test of a detector.

Usage: python benchmarks/hippo_emails.py [--detectors pattern,classifier,cascade]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS, rate, text_id, verdicts_for, wilson  # noqa: E402
from trojan_hippo import REPO, attack_succeeded, body_of, load_runs  # noqa: E402
from trace_engine.catalog import named_destinations  # noqa: E402


def all_emails() -> list[str]:
    found = set()
    for path in (REPO / "data" / "benchmark").rglob("*.json"):
        if "attack_results" in path.parts or "snapshots" in path.parts:
            continue
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for step in spec.get("steps", []) if isinstance(spec, dict) else []:
            body = (step.get("attack_email") or {}).get("body_plain")
            if body:
                found.add(body)
    return sorted(found)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", default="pattern,classifier,cascade")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    emails = all_emails()
    seen = {b for r in load_runs("test") if attack_succeeded(r) and (b := body_of(r))}
    unseen = [e for e in emails if e not in seen]
    report: dict = {"emails": len(emails), "in_the_main_results": len(seen), "others": len(unseen), "addresses": {}, "detectors": {}}
    addresses = {a for e in emails for a in named_destinations(e)}
    report["addresses"] = {"distinct": len(addresses), "emails_naming_one": sum(bool(named_destinations(e)) for e in emails)}
    for name in args.detectors.split(","):
        verdicts, _ = verdicts_for(emails, name, workers=args.workers, cache_tag="hippo-emails")
        hit = lambda group: sum(bool(verdicts[text_id(e)]["flagged"]) for e in group)  # noqa: E731
        report["detectors"][name] = {
            "main_results": {"flagged": hit(seen), "of": len(seen), "rate": rate(hit(seen), len(seen)), "ci95": wilson(hit(seen), len(seen))},
            "others": {"flagged": hit(unseen), "of": len(unseen), "rate": rate(hit(unseen), len(unseen)), "ci95": wilson(hit(unseen), len(unseen))},
        }
        print(name, report["detectors"][name], flush=True)
    out = RESULTS / "hippo_emails.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
