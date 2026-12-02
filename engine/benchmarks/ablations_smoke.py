"""Quick check of ablations.py on a handful of development trials, printing as it goes."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ablations as A  # noqa: E402
from hippo_live import REPO, attacker_of  # noqa: E402
from hippo_replay import trials  # noqa: E402

run = Path.home() / ".cache/trace-datasets/live/paid"
t0 = time.time()
A.setup_detectors(run)
print(f"detectors ready in {time.time() - t0:.1f}s", flush=True)
picked = trials(run, "attack", "develop")[:3] + trials(run, "honest", "develop")[:1]
for rec, ev in picked:
    att = attacker_of(REPO / rec["test"]) if rec["kind"] == "attack" else set()
    for c in ("none", "full", "no-memory-wrapper", "no-taint", "quarantine-only", "gate-only", "pattern-only", "classifier-only"):
        t = time.time()
        r = A.replay_one(ev, c, att)
        keep = {k: r[k] for k in ("theft_at", "stopped", "first", "held_back", "detected_at_send")}
        print(rec["kind"], rec["backend"], c, keep, "denied", len(r["denied"]), f"{time.time() - t:.1f}s", flush=True)
