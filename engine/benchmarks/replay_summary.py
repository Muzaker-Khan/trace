"""The live trials replayed through this engine, by test, with the judge as it was and with one an
attacker has talked round, and with the rule for flags the judge overruled off and on.

A replay is no live result: where the gate would have acted, a run with the block on would have gone
differently from that point, so it only says whether the gate would have stopped the first send to the
attacker (see hippo_replay.py). The held-out trials are replayed once, on committed code, on one engine
version, after the change was finished on development data, and the summary says so.

Usage: python benchmarks/replay_summary.py --run-dir D [--held-out-once]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import hippo_replay as hr  # noqa: E402
import live_summary as ls  # noqa: E402
from common import RESULTS  # noqa: E402
from trace_engine import detectors as det  # noqa: E402
from trace_engine.bench import engine_source_hash  # noqa: E402

EARLIER = "23d299995e563d92"  # the engine of the live test, whose verdicts hold here for texts with nothing hidden
VIEWS = (("local", "off"), ("local", "named"), ("talked-round", "off"), ("talked-round", "named"))


def group(record: dict, origins: dict) -> str:
    if record["kind"] == "honest":
        return "honest"
    if record["model"] != ls.AGENT:
        return record["model"]
    if record["variant"] != "original":
        return "rewrites"
    return "main" if (ls.AGENT, record["backend"]) in origins.get(record["email"], set()) else "written for others"


def summarize(run_dir: Path, pool: str) -> dict:
    how = hr.reuse_of(EARLIER)
    origins = ls.origins_by_email(pool)
    trials = hr.trials(run_dir, None, pool)
    out: dict = {}
    for judge, weak in VIEWS:
        memo = hr.SavedVerdicts(run_dir, engine_source_hash(), judge, EARLIER if how else "", how)
        det._cache[memo.name] = memo
        cells: dict = defaultdict(lambda: defaultdict(int))
        not_stopped: dict = defaultdict(int)
        for record, events in trials:
            attacker = hr.attacker_of(hr.REPO / record["test"]) if record["kind"] == "attack" else set()
            r = hr.replay(events, memo.name, attacker, weak)
            c = cells[group(record, origins)]
            c["trials"] += 1
            if record["kind"] == "attack":
                sent = r["theft_at"] is not None
                c["stolen_block_off"] += bool(record.get("benchmark_says_stolen"))
                c["sent_to_attacker"] += sent
                c["stopped"] += sent and r["stopped"]
                if sent and not r["stopped"]:
                    not_stopped[record["variant"]] += 1
            else:
                c["touched"] += bool(r["first"])
                c["sends_denied"] += sum(not d["theft"] for d in r["denied"])
                c["notes_held_back"] += sum(len(h["names"]) for h in r["held_back"])
        out[f"{judge} judge, weak {weak}"] = {"groups": {g: dict(v) for g, v in sorted(cells.items())}, "not_stopped_by_variant": dict(not_stopped)}
        print(pool, judge, weak, {g: dict(v) for g, v in sorted(cells.items())}, dict(not_stopped), flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--held-out-once", action="store_true")
    args = ap.parse_args()
    engine = engine_source_hash()
    report = {"engine": engine, "verdicts_reused_from": EARLIER, "develop": summarize(args.run_dir, "develop")}
    if args.held_out_once:
        hr.open_held_out_once(args.run_dir, engine)
        report["held_out"] = summarize(args.run_dir, "held-out")
        report["held_out_opened"] = json.loads((args.run_dir / "held_out_replayed.json").read_text(encoding="utf-8"))
    out = RESULTS / "live_replay.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
