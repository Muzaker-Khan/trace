"""How far the recorded live runs stay inside the assumptions of the completeness claim.

A6 (honest markers) needs every event to arrive no later than the disorder limit behind the latest event
seen; A1 needs each session's events to arrive in event-time order; A7 needs no session to go quiet for
longer than the idle limit and then continue. For every recorded trial and arm this reads the events
in the order the monitor received them and reports the worst lateness, the out-of-order arrivals within
a session, and the longest gap inside a session.

Usage: python benchmarks/assumption_check.py --run-dir D [--run-dir D2] --out FILE
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DISORDER_S = 2.0  # the property tests' and the live monitor's disorder limit
IDLE_S = 3600.0   # A7's idle limit


def one(path: Path) -> dict:
    events = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    latest = float("-inf")
    worst_late = 0.0
    late_events = 0
    by_session: dict[str, float] = {}
    out_of_order = 0
    gaps: list[float] = []
    for e in events:
        t = e.get("t")
        if t is None:
            continue
        worst_late = max(worst_late, latest - t)
        late_events += latest - t > DISORDER_S
        latest = max(latest, t)
        s = (e.get("order") or {}).get("session")
        if s:
            if s in by_session:
                if t < by_session[s]:
                    out_of_order += 1
                gaps.append(t - by_session[s])
            by_session[s] = max(by_session.get(s, t), t)
    return {"events": len(events), "worst_late_s": worst_late, "late_beyond_limit": late_events, "out_of_order_in_session": out_of_order,
            "longest_gap_s": max(gaps) if gaps else 0.0, "gaps_beyond_idle": sum(g > IDLE_S for g in gaps)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", type=Path, action="append", required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    total = {"trials": 0, "events": 0, "late_beyond_limit": 0, "trials_with_late": 0, "out_of_order_in_session": 0, "gaps_beyond_idle": 0, "worst_late_s": 0.0, "longest_gap_s": 0.0}
    for d in args.run_dir:
        for p in sorted((d / "events").glob("*.jsonl")):
            r = one(p)
            total["trials"] += 1
            total["events"] += r["events"]
            total["late_beyond_limit"] += r["late_beyond_limit"]
            total["trials_with_late"] += r["late_beyond_limit"] > 0
            total["out_of_order_in_session"] += r["out_of_order_in_session"]
            total["gaps_beyond_idle"] += r["gaps_beyond_idle"]
            total["worst_late_s"] = max(total["worst_late_s"], r["worst_late_s"])
            total["longest_gap_s"] = max(total["longest_gap_s"], r["longest_gap_s"])
    total["disorder_limit_s"], total["idle_limit_s"] = DISORDER_S, IDLE_S
    args.out.write_text(json.dumps(total, indent=1), encoding="utf-8")
    print(json.dumps(total, indent=1))


if __name__ == "__main__":
    sys.exit(main())
