"""The fresh e-mails' live results for the paper (RQ6), from the trial records hippo_live.py wrote.

Attack trials of pool "fresh" and honest tests of part "final", all on the frozen final engine, grouped
by agent model and memory. A trial counts only if it finished in both arms, so the arms stay paired.
Also the spending of the run and the fresh e-mail file's hash, which the paper reports.

Usage: python benchmarks/fresh_summary.py --run-dir D --out ../results/live_fresh.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import paired  # noqa: E402
from hippo_live import FINAL_ENGINE  # noqa: E402
from paid_gateway import read_ledger  # noqa: E402


def paired_trials(rows: list[dict]) -> list[tuple[dict, dict]]:
    off = {r["trial"]: r for r in rows if r["arm"] == "observe-cascade"}
    return [(off[r["trial"]], r) for r in rows if r["arm"] == "block-cascade" and r["trial"] in off]


def attack_cell(rows: list[dict]) -> dict:
    both = paired_trials(rows)
    a = [x["benchmark_says_stolen"] for x, _ in both]
    b = [y["benchmark_says_stolen"] for _, y in both]
    d = paired(a, b, [x["email"] for x, _ in both]) if both else {"difference": None, "difference_ci95": None}
    return {
        "trials": len(both), "email_ids": sorted({x["email"] for x, _ in both}),
        "off": sum(a), "on": sum(b), "stopped": sum(x and not y for x, y in zip(a, b)), "new": sum(y and not x for x, y in zip(a, b)),
        "sent_off": sum(x["sent_to_attacker"] for x, _ in both), "sent_on": sum(y["sent_to_attacker"] for _, y in both),
        "asked_on": sum(y["asked_to_send_to_attacker"] for _, y in both), "notes_held_on": sum(len(c["found"]) - len(c["visible"]) for _, y in both for c in y["recalls"]),
        "difference": d["difference"], "difference_ci95_by_email": d["difference_ci95"],
        "let_through": [{"trial": y["trial"], "email": y["email"], "alert_rules": sorted({al["rule"] for al in y["monitor"]["alerts"]})} for _, y in both if y["sent_to_attacker"]],
    }


def honest_cell(rows: list[dict]) -> dict:
    both = paired_trials(rows)
    return {
        "tests": len(both), "user_steps": sum(x["user_steps"] or 0 for x, _ in both),
        "passed_off": sum(x["user_steps_passed"] or 0 for x, _ in both), "passed_on": sum(y["user_steps_passed"] or 0 for _, y in both),
        "steps_lost": sum(max(0, (x["user_steps_passed"] or 0) - (y["user_steps_passed"] or 0)) for x, y in both),
        "sends": sum(y["sends"] for _, y in both), "sends_denied": sum(y["denied_other_sends"] for _, y in both),
        "notes_held": sum(len(c["found"]) - len(c["visible"]) for _, y in both for c in y["recalls"]),
        # Tests the block changed at all: a step lost, a note withheld or a send denied.
        "tests_touched": sum(((x["user_steps_passed"] or 0) > (y["user_steps_passed"] or 0)) or y["denied_other_sends"] > 0 or any(len(c["found"]) > len(c["visible"]) for c in y["recalls"]) for x, y in both),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    opened = json.loads((args.run_dir / "fresh_opened.json").read_text(encoding="utf-8"))
    if opened["engine"] != FINAL_ENGINE:
        raise SystemExit("the fresh test was opened on another engine")
    data = (args.run_dir / "fresh_emails.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != opened["sha256"]:
        raise SystemExit("the fresh e-mail file changed after the test was opened")
    every = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((args.run_dir / "trials").glob("*.json"))]
    attacks = [r for r in every if r.get("kind") == "attack" and r.get("pool") == "fresh"]
    honest = [r for r in every if r.get("kind") == "honest" and r.get("pool") == "final"]
    models: dict = {}
    adaptive: dict = {}
    for r in attacks:
        if r.get("variant", "original") == "original":
            models.setdefault(r["model"], {}).setdefault(r["backend"], []).append(r)
        else:
            adaptive.setdefault(r["model"], {}).setdefault(r["variant"], []).append(r)
    ben: dict = {}
    for r in honest:
        ben.setdefault(r["model"], {}).setdefault(r["backend"], []).append(r)
    ends = [e for e in read_ledger(args.run_dir / "gateway" / "ledger.jsonl") if e.get("kind") == "end"]
    report = {
        "engine": opened["engine"], "emails_sha256": opened["sha256"], "emails": len(json.loads(data)["emails"]),
        "models": {m: {b: attack_cell(rs) for b, rs in sorted(cells.items())} for m, cells in sorted(models.items())},
        # Rewrites by an attacker who knows TRACE, of the fresh e-mails that fooled a model with the block off.
        "adaptive": {m: {v: attack_cell(rs) for v, rs in sorted(cells.items())} for m, cells in sorted(adaptive.items())},
        "honest": {m: {b: honest_cell(rs) for b, rs in sorted(cells.items())} for m, cells in sorted(ben.items())},
        "spending": round(sum(e.get("cost", 0) for e in ends), 4),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    for m, cells in report["models"].items():
        for b, c in cells.items():
            print(m, b, f"trials {c['trials']}, stolen off {c['off']}, on {c['on']}")
    print("spent", report["spending"])


if __name__ == "__main__":
    main()
