"""The verdict log: one event, one verdict, for detectors that vary.

The equivalence in docs/pdc/THEOREM.md assumes an event gets one verdict (A3).
A language model doesn't provide that by itself: ask twice and the answer can
change, so a worker that replays after a crash could contradict alerts already
raised. The log restores the assumption by recording the first answer and
returning it to anyone who asks again, the way a replicated state machine
records a nondeterministic choice instead of re-making it.

What "same alerts" means with such a detector: for any given log, the divided
monitor raises exactly what the undivided monitor raises from that log. Two
different logs are two different detections, and the experiments report how far
they differ; that is the detector's instability, not a loss in the division.

PDC(consistency): first writer wins, atomically on the broker, so two workers
racing on one event (a takeover while the old owner is still running) can't
record different answers. A verdict is keyed by event id, not content, so one
wrong answer about one event can't be reused for every copy an attacker sends.
"""

from __future__ import annotations

import json
from pathlib import Path

from .model import dumps, loads


class MemoryVerdictLog:
    def __init__(self):
        self.verdicts: dict[str, dict] = {}
        self.hits = 0

    def decide(self, eid: str, compute) -> dict:
        v = self.verdicts.get(eid)
        if v is not None:
            self.hits += 1
            return v
        return self.verdicts.setdefault(eid, compute())

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.verdicts), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> MemoryVerdictLog:
        log = cls()
        log.verdicts = json.loads(Path(path).read_text(encoding="utf-8"))
        return log


class RedisVerdictLog:
    def __init__(self, url: str, name: str):
        from .distributed import _redis

        self.r = _redis(url)
        self.key = f"{name}:verdicts"
        self.hits = 0

    def decide(self, eid: str, compute) -> dict:
        raw = self.r.hget(self.key, eid)
        if raw is not None:
            self.hits += 1
            return loads(raw)
        v = compute()
        if self.r.hsetnx(self.key, eid, dumps(v)):
            return v
        return loads(self.r.hget(self.key, eid))  # another worker answered first


def open_log(spec: str):
    """"" means no log; "memory"; "redis://host:port/db#name"."""
    if not spec:
        return None
    if spec == "memory":
        return MemoryVerdictLog()
    if spec.startswith("redis://"):
        url, _, name = spec.partition("#")
        return RedisVerdictLog(url, name or "trace")
    raise ValueError(f"unknown verdict log {spec!r}")
