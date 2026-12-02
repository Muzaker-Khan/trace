"""What tamper evidence costs per event, and how reliably it finds tampering.

Seals and verifies real-sized records, then tampers at random, many times over, and
counts how often each kind of tampering is found. The tail cut is reported with and
without an anchor, since that is the one case a chain can't find alone.

Usage: python benchmarks/integrity_cost.py
"""

from __future__ import annotations

import json
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS  # noqa: E402
from trace_engine.integrity import ChainVerifier, ChainWriter  # noqa: E402

KEY = b"k" * 32


def timing(record_bytes: int, n: int = 50_000, repeats: int = 7) -> dict:
    record = b"x" * record_bytes
    seal, check = [], []
    for _ in range(repeats):
        w = ChainWriter(KEY, "log")
        t = time.perf_counter()
        sealed = [w.seal(record) for _ in range(n)]
        seal.append((time.perf_counter() - t) / n)
        v = ChainVerifier(KEY, "log")
        t = time.perf_counter()
        for seq, tag in sealed:
            v.check(seq, record, tag)
        check.append((time.perf_counter() - t) / n)
    wire = len(json.dumps({"sq": n, "mc": sealed[-1][1]}, separators=(",", ":")))
    return {"record_bytes": record_bytes, "seal_us": round(statistics.median(seal) * 1e6, 2), "verify_us": round(statistics.median(check) * 1e6, 2), "added_bytes_per_event": wire}


def found(kind: str, rng: random.Random, n: int = 40) -> tuple[bool, bool]:
    """(found by the chain, found with an anchor as well)"""
    w = ChainWriter(KEY, "log")
    rows = [(*w.seal(f"r{i}".encode()), f"r{i}".encode()) for i in range(n)]
    anchor = w.anchor()
    i = rng.randrange(1, n - 1)
    if kind == "edit":
        rows[i] = (rows[i][0], rows[i][1], rows[i][2] + b"!")
    elif kind == "delete":
        del rows[i]
    elif kind == "swap":
        rows[i], rows[i + 1] = rows[i + 1], rows[i]
    elif kind == "tail cut":
        rows = rows[:i]
    elif kind == "forged with stolen key":
        forger = ChainWriter(w._key, "log")
        forger.seq, forger.prev = i, bytes.fromhex(rows[i - 1][1])
        seq, tag = forger.seal(b"forged")
        rows[i] = (seq, tag, b"forged")
    v = ChainVerifier(KEY, "log")
    for seq, tag, rec in rows:
        v.check(seq, rec, tag)
    by_chain = bool(v.problems)
    v.check_anchor(*anchor)
    return by_chain, bool(v.problems)


def main() -> None:
    rng = random.Random(1)
    trials = 5000
    detection = {}
    for kind in ("edit", "delete", "swap", "forged with stolen key", "tail cut"):
        rows = [found(kind, rng) for _ in range(trials)]
        detection[kind] = {"trials": trials, "found_by_chain": sum(r[0] for r in rows), "found_with_anchor": sum(r[1] for r in rows)}
        print(kind, detection[kind], flush=True)
    report = {"timing": [timing(s) for s in (200, 1500, 8192)], "detection": detection}
    print(report["timing"], flush=True)
    out = RESULTS / "integrity_cost.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
