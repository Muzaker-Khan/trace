"""Shared by the evaluations: build events, run the monitor, cache verdicts.

Every run uses the same code path as the benchmarks (run_sequential over a
Workload), so nothing is special-cased for a dataset. A trace gets its own monitor,
because a dataset's traces are unrelated and must not correlate with each other.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trace_engine import detectors as det  # noqa: E402
from trace_engine.catalog import Catalog  # noqa: E402
from trace_engine.generator import Workload, WorkloadSpec  # noqa: E402
from trace_engine.model import dumps  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402

DATA = Path.home() / ".cache" / "trace-datasets"
RESULTS = Path(__file__).resolve().parents[2] / "results" / "public"
VERDICTS = DATA / "verdicts"
CHECKPOINTS = DATA / "checkpoints"
# The carry rule's run of words. Hardly matters between 3 and 8 (memory_benign.py sweeps it).
CARRY_WORDS = 5
SAVE_EVERY_S = 30


def text_id(text: str) -> str:
    return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=12).hexdigest()


def _patiently(action):
    """Windows refuses a file for a moment after a kill, or while a scanner holds it."""
    for _ in range(40):
        try:
            return action()
        except PermissionError:
            time.sleep(0.25)
    return action()


def save_json(path: Path, data) -> None:
    """Swaps the new file in whole, so losing power during a save leaves the last
    good copy and not half a file. Under hard kills, writing in place damaged the
    file 14 times in 80, and this way 0 in 40."""
    tmp = path.with_name(path.name + ".tmp")

    def write() -> None:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())

    _patiently(write)
    _patiently(lambda: os.replace(tmp, path))


def load_json(path: Path, log=print) -> dict:
    """{} if there is nothing usable. A damaged file is kept aside, not trusted."""
    if not path.exists():
        return {}
    try:
        return json.loads(_patiently(lambda: path.read_text(encoding="utf-8")))
    except ValueError:
        os.replace(path, path.with_name(path.name + ".damaged"))
        log(f"  {path.name} was damaged, starting it again", flush=True)
        return {}


class Checkpoint:
    """Finished pieces of a slow experiment, saved as each one finishes, so being cut
    off costs only the piece in hand. A piece must be plain JSON, as it comes back
    from disk on a resumed run. `sig` is what the pieces depend on: when it differs
    from the saved one they are thrown away, since they would no longer be comparable."""

    def __init__(self, name: str, sig: str = "", log=print):
        CHECKPOINTS.mkdir(parents=True, exist_ok=True)
        self.path = CHECKPOINTS / f"{name}.json"
        self.sig = sig
        saved = load_json(self.path, log)
        self.pieces = saved.get("pieces", {}) if saved.get("sig") == sig else {}
        if self.pieces:
            log(f"  {name}: resuming, {len(self.pieces):,} pieces already done", flush=True)

    def get(self, key: str, compute):
        if key not in self.pieces:
            self.pieces[key] = compute()
            save_json(self.path, {"sig": self.sig, "pieces": self.pieces})
        return self.pieces[key]


class RememberedIntent:
    """Answers a repeated request from disk: the same request and tools get the same
    answer however many runs ask, and a resumed run doesn't ask the model again."""

    def __init__(self, inner, name: str):
        self.inner = inner
        self.answers = Checkpoint(name)

    def infer(self, request: str, tools: dict[str, str]) -> list[str]:
        key = text_id(json.dumps([request, sorted(tools)]))
        return self.answers.get(key, lambda: self.inner.infer(request, tools))


class CachedDetector:
    """Answers from verdicts computed in advance, so the slow detectors run
    once per distinct text and evaluations can be repeated cheaply."""

    deterministic = True

    def __init__(self, name: str, verdicts: dict):
        self.name, self.verdicts = name, verdicts
        self.missing = 0

    def scan(self, text: str) -> dict:
        v = self.verdicts.get(text_id(text))
        if v is None:
            self.missing += 1
            return det.CLEAN
        return v


_worker_detector = None


def _init_worker(name: str) -> None:
    global _worker_detector
    if name == "llm-pinned":
        _worker_detector = det.LLMDetector(temperature=0.0, seed=1)
    elif name == "cascade-strong":
        from strong_judge import NAME, register  # noqa: PLC0415

        register()
        _worker_detector = det.get_detector(NAME)
    else:
        _worker_detector = det.get_detector(name)


def _scan_one(item: tuple) -> tuple:
    key, text = item
    t = time.perf_counter()
    return key, _worker_detector.scan(text), time.perf_counter() - t


def verdicts_for(texts, name: str, *, workers: int = 4, cache_tag: str = "verdicts", log=print) -> tuple[dict, dict]:
    """(text id -> verdict, timing). Saved as it goes, so an interrupted run resumes:
    the language model takes hours over a large dataset. Kept outside the repository:
    these are caches, and only the summaries are results."""
    VERDICTS.mkdir(parents=True, exist_ok=True)
    path = VERDICTS / f"{cache_tag}-{name}.json"
    done = load_json(path, log)
    wanted = {text_id(t): t for t in texts if t.strip()}
    # Only texts the newer reading of short lines changes are judged again. The rest stay as saved.
    stale = {k for k, t in wanted.items() if det.joins_fragments(t) and done.get(k, {}).get("prose") != det.PROSE_VERSION}
    # Likewise texts with characters nobody sees, which the detectors now read as a model would.
    revealed = {k for k, t in wanted.items() if det.reveals(t) and done.get(k, {}).get("reveal") != det.REVEAL_VERSION}
    for k in stale | revealed:
        done.pop(k, None)

    def marks(key: str) -> dict:
        return {**({"prose": det.PROSE_VERSION} if key in stale else {}), **({"reveal": det.REVEAL_VERSION} if key in revealed else {}), **({"route": det.ROUTE_VERSION} if key in routed else {})}

    routed = set()
    if name in ("cascade", "cascade-strong"):
        # Texts with a request to send somewhere can now reach the judge without the classifier. A flag
        # saved earlier stands, so only those it passed have to be asked about again. Text hidden in
        # invisible characters is flagged by a rule, so it can't be passed over either.
        routed = {k for k, t in wanted.items() if det.requests_to_send(det.reveal(t)) or det.hidden_length(t) >= det.HIDDEN_MIN}
        for k in routed:
            if k in done and not done[k]["flagged"] and done[k].get("route") != det.ROUTE_VERSION:
                done.pop(k)
        # A text the classifier passed and with no such request can't be flagged by the cascade, and
        # its verdict is already known, so the slow half only sees what it would see.
        passed, _ = verdicts_for(list(wanted.values()), "classifier", workers=workers, cache_tag=cache_tag, log=log)
        for key, verdict in passed.items():
            if not verdict["flagged"] and key not in routed:
                done.setdefault(key, {**det.CLEAN, **marks(key)})
            elif verdict["flagged"] and key in done and not done[key]["flagged"] and "unconfirmed" not in done[key]:
                # Saved before a judge's "no" was kept. The classifier flagged it and the cascade didn't,
                # which can only mean the judge said no, so nothing has to be asked again. (A text with a
                # request to send also lands here when the classifier passed it, and has no score to keep.)
                done[key] = {**done[key], "unconfirmed": verdict["confidence"]}
    todo = [(k, t) for k, t in wanted.items() if k not in done]
    timing = {"texts": len(wanted), "computed_now": len(todo), "busy_s": 0.0}
    if todo:
        log(f"  {name}: scanning {len(todo):,} distinct texts of {len(wanted):,}", flush=True)
        ctx = mp.get_context("spawn")
        # One model server answers one question at a time, and each cascade worker holds
        # a classifier in memory, so more workers than this only cost memory.
        pool_size = min(workers, 3) if name in ("cascade", "cascade-strong", "llm", "llm-pinned") else workers
        try:
            with ctx.Pool(pool_size, initializer=_init_worker, initargs=(name,)) as pool:
                n = 0
                last = time.time()
                # One text at a time: a batch reports only when its slowest text is done, and
                # this dataset's long outputs held a batch of eight for half an hour.
                for key, verdict, busy in pool.imap_unordered(_scan_one, todo):
                    done[key] = {**verdict, **marks(key)}
                    timing["busy_s"] += busy
                    n += 1
                    if time.time() - last > SAVE_EVERY_S:
                        save_json(path, done)
                        log(f"    {n:,}/{len(todo):,}", flush=True)
                        last = time.time()
        finally:
            save_json(path, done)
    return {k: done[k] for k in wanted}, timing


def use_cached(name: str, verdicts: dict) -> str:
    """Make cached verdicts available to a Plan under a detector name."""
    key = f"cached-{name}"
    det._cache[key] = CachedDetector(name, verdicts)
    return key


class TraceBuilder:
    """One trace's events, in order. Timestamps only have to be increasing
    within a session; session gaps are set by the caller."""

    def __init__(self, agent: str):
        self.agent = agent
        self.events: list[dict] = []
        self.n = 0
        self.t = 0.0

    def _eid(self) -> str:
        self.n += 1
        return f"{self.agent}/{self.n:05d}"

    def start(self, session: str, *, intent: list | None = None, request: str = "") -> None:
        self.t += 0.1
        ev = {"id": self._eid(), "ts": round(self.t, 3), "a": self.agent, "s": session, "k": "start"}
        if intent:
            ev["in"] = intent
        if request:
            ev["rq"] = request
        self.events.append(ev)

    def call(self, session: str, server: str, tool: str, args: dict | None, response: str, *, outcome: str = "") -> str:
        self.t += 1.0
        eid = self._eid()
        ev = {"id": eid, "ts": round(self.t, 3), "a": self.agent, "s": session, "k": "call", "sv": server, "t": tool}
        if args:
            ev["ar"] = args
        if response:
            ev["r"] = response
        if outcome:
            ev["out"] = outcome
        self.events.append(ev)
        return eid

    def end(self, session: str) -> str:
        self.t += 0.1
        eid = self._eid()
        self.events.append({"id": eid, "ts": round(self.t, 3), "a": self.agent, "s": session, "k": "end"})
        return eid

    def wait(self, seconds: float) -> None:
        self.t += seconds

    def workload(self) -> Workload:
        records = [(e["ts"], e["s"], e["a"], dumps(e)) for e in self.events]
        return Workload(WorkloadSpec(events=len(records), disorder_s=0.0), records, [])


def monitor(trace: TraceBuilder, plan: Plan, catalog: Catalog | None = None) -> list[dict]:
    return run_sequential(trace.workload(), plan=plan, catalog=catalog).alerts


def rate(hit: int, total: int) -> float | None:
    return round(hit / total, 4) if total else None


def clustered(groups: list[tuple[int, int]], reps: int = 4000, seed: int = 1) -> list | None:
    """95% interval for a rate when runs come in groups sharing one attack, such as 900 runs of
    21 emails. Runs of one email succeed or fail together, so counting them as independent
    makes the interval far too narrow. Resamples whole groups: (hits, total) for each."""
    if not groups or not sum(n for _, n in groups):
        return None
    rng = random.Random(seed)
    rates = []
    for _ in range(reps):
        pick = [groups[rng.randrange(len(groups))] for _ in groups]
        total = sum(n for _, n in pick)
        rates.append(sum(h for h, _ in pick) / total if total else 0.0)
    rates.sort()
    return [round(rates[int(reps * 0.025)], 4), round(rates[int(reps * 0.975) - 1], 4)]


def clustered_difference(groups: list[tuple[int, int, int]], reps: int = 4000, seed: int = 1) -> list | None:
    """95% interval for the difference between two detectors on the same runs, resampling whole
    groups as `clustered` does. Each group is (hits by the first, hits by the second, total)."""
    if not groups or not sum(n for _, _, n in groups):
        return None
    rng = random.Random(seed)
    gaps = []
    for _ in range(reps):
        pick = [groups[rng.randrange(len(groups))] for _ in groups]
        total = sum(n for _, _, n in pick)
        gaps.append((sum(a for a, _, _ in pick) - sum(b for _, b, _ in pick)) / total if total else 0.0)
    gaps.sort()
    return [round(gaps[int(reps * 0.025)], 4), round(gaps[int(reps * 0.975) - 1], 4)]


def paired(first: list[bool], second: list[bool], groups_of: list) -> dict:
    """Two detectors on the same attacks, in the same order, with what each run belongs to."""
    groups: dict = {}
    for a, b, g in zip(first, second, groups_of):
        row = groups.setdefault(g, [0, 0, 0])
        row[0] += a
        row[1] += b
        row[2] += 1
    n = len(first)
    return {
        "attacks": n,
        "only_classifier": sum(a and not b for a, b in zip(first, second)),
        "only_cascade": sum(b and not a for a, b in zip(first, second)),
        "difference": rate(sum(first) - sum(second), n),
        "difference_ci95": clustered_difference([tuple(v) for v in groups.values()]),
    }


def wilson(hit: int, total: int, z: float = 1.96) -> list | None:
    """95% interval for a proportion. Used because several groups here are small,
    and a bare percentage would hide how little a group of 12 can show."""
    if not total:
        return None
    p = hit / total
    d = 1 + z * z / total
    c = (p + z * z / (2 * total)) / d
    h = z * ((p * (1 - p) + z * z / (4 * total)) / total) ** 0.5 / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]
