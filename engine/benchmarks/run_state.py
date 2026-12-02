"""Small questions the run scripts ask.

  version             changes when the engine or a benchmark changes, so results from
                      different code are never mixed under one run
  unfinished PRESET   the newest timed run of PRESET, if it is incomplete and on this code

Usage: python benchmarks/run_state.py version | unfinished paper
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trace_engine.bench import RESULTS_DIR, engine_source_hash  # noqa: E402


def version() -> str:
    h = hashlib.blake2b(digest_size=8)
    h.update(engine_source_hash().encode())
    for path in sorted(Path(__file__).resolve().parent.glob("*.py")):
        h.update(path.name.encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def unfinished(preset: str) -> str:
    runs = sorted(RESULTS_DIR.glob(f"*-{preset}"), key=lambda p: p.name)
    path = runs[-1] / "results.json" if runs else None
    if path is None or not path.exists():
        return ""
    doc = json.loads(path.read_text(encoding="utf-8"))
    same_code = doc["environment"].get("engine_source_hash") == engine_source_hash()
    return str(runs[-1]) if same_code and not doc.get("complete") else ""


if __name__ == "__main__":
    print(version() if sys.argv[1] == "version" else unfinished(sys.argv[2]))
