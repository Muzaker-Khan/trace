"""Engine HTTP API (port 8400): live cluster status, live demo controls,
benchmark results, and the ingest endpoint for real tool-call telemetry.

Read-only endpoints are open (they leak nothing beyond what the dashboard
shows). Everything that changes state — starting traffic, killing a worker,
running a benchmark, ingesting events — needs the same bearer token as the
proxy control API, compared in constant time, and fails CLOSED when no token
is configured: killing workers is a denial-of-service primitive and ingest
is an alert-injection one.
"""

from __future__ import annotations

import hmac
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .bench import RESULTS_DIR
from .distributed import DEFAULT_REDIS_URL, Keys, _redis
from .generator import WorkloadSpec, generate
from .live import LIVE_RUN, live_plan
from .model import dumps, loads
from .ocsf import alert_to_ocsf
from .router import route

REDIS_URL = os.environ.get("TRACE_REDIS_URL", DEFAULT_REDIS_URL)
PARTITIONS = int(os.environ.get("TRACE_PARTITIONS", "32"))
STREAM_MAXLEN = 20_000  # per partition; bounds broker memory in a process that never ends
K = Keys(LIVE_RUN)
_TOKEN_FILE = Path(os.environ.get("TRACE_CONTROL_TOKEN_FILE", Path(__file__).resolve().parents[2] / "proxy" / ".control-token"))


def _token() -> str:
    env = os.environ.get("TRACE_CONTROL_TOKEN", "").strip()
    if env:
        return env
    try:
        return _TOKEN_FILE.read_text().strip()
    except OSError:
        return ""


def require_auth(authorization: str = Header(default="")) -> None:
    token = _token()
    if not token:
        raise HTTPException(503, "engine control unconfigured: TRACE_CONTROL_TOKEN not set, refusing privileged requests")
    if not hmac.compare_digest(authorization.strip(), f"Bearer {token}"):
        raise HTTPException(401, "invalid or missing control token")


app = FastAPI(title="TRACE Correlation Engine")


def _r():
    return _redis(REDIS_URL)


# --- live traffic (the router role) ---------------------------------------------


class LiveRouter:
    """Replays freshly generated synthetic traffic at a target rate, forever.
    Each loop uses a new seed and new ids, mapped onto wall-clock time so it
    lines up with real events arriving on /ingest."""

    def __init__(self):
        self.thread: threading.Thread | None = None
        self.stop = threading.Event()
        self.rate = 0.0
        self.sent = 0
        self.loops = 0
        self.started_at: float | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def start(self, rate: float) -> None:
        if self.running:
            self.rate = rate
            return
        self.stop.clear()
        self.rate, self.sent, self.loops, self.error = rate, 0, 0, None
        self.started_at = time.time()
        self.thread = threading.Thread(target=self._run, name="trace-live-router", daemon=True)
        self.thread.start()

    def _run(self) -> None:
        r = _r()
        plan = live_plan()
        try:
            while not self.stop.is_set():
                wl = generate(WorkloadSpec(events=20_000, seed=10_000 + self.loops))
                base = time.time()
                tag = f"L{int(base)}-"
                # Squeeze the synthetic timeline so event time advances at
                # about wall-clock pace at the chosen rate. Otherwise its
                # watermarks would run ahead of the real gateway events
                # arriving on the same partitions (wall-clock stamped), and
                # their facts would look expired on arrival.
                t0 = wl.records[0][0]
                span = max(1.0, max(r[0] for r in wl.records) - t0)
                scale = min(1.0, (len(wl.records) / max(1.0, self.rate)) / span)
                records = []
                for _, _, _, raw in wl.records:
                    d = loads(raw)
                    d["id"] = tag + d["id"]
                    d["s"] = tag + d["s"]
                    d["ts"] = round(base + (d["ts"] - t0) * scale, 3)
                    records.append((d["ts"], d["s"], d["a"], dumps(d)))

                class _Stop(Exception):
                    pass

                def send_batch(p, payload, n, ingest):
                    if self.stop.is_set():
                        raise _Stop
                    r.xadd(K.ev(p), {b"b": payload, b"n": n, b"i": repr(ingest)}, maxlen=STREAM_MAXLEN, approximate=True)
                    self.sent += n

                def send_watermark(ts):
                    pipe = r.pipeline(transaction=False)
                    for p in range(PARTITIONS):
                        pipe.xadd(K.ev(p), {b"wm": repr(ts)}, maxlen=STREAM_MAXLEN, approximate=True)
                    pipe.execute()

                try:
                    route(records, partitions=PARTITIONS, partition_key=plan.partition_key, batch=16, disorder_s=wl.spec.disorder_s,
                          send_batch=send_batch, send_watermark=send_watermark, send_eos=lambda: None, watermark_every=1000, rate=max(1.0, self.rate))
                except _Stop:
                    return
                self.loops += 1
        except Exception as e:  # surfaced on /status rather than dying silently
            self.error = f"{type(e).__name__}: {e}"


ROUTER = LiveRouter()


class LiveStart(BaseModel):
    rate: float = Field(default=1500.0, gt=0, le=50_000)


class KillRequest(BaseModel):
    worker: str | None = None  # a worker id from /status; default: whichever checks in first


class IngestRequest(BaseModel):
    events: list[dict] = Field(max_length=5_000)


class BenchRequest(BaseModel):
    preset: str = Field(default="quick", pattern="^(smoke|quick|lab|full)$")
    experiments: str | None = Field(default=None, pattern="^(E[1-7])(,E[1-7])*$")


_bench_proc: subprocess.Popen | None = None
_bench_log = RESULTS_DIR / "bench-run.log"


@app.get("/health")
def health():
    return {"ok": True, "authConfigured": bool(_token())}


@app.get("/status")
def status():
    """PDC(load-balancing, fault-tolerance): the live picture of the cluster —
    who is alive, who owns which partition, and how far behind each
    partition's consumer is."""
    try:
        r = _r()
        now = time.time()
        hb = {w.decode(): now - float(t) for w, t in r.hgetall(K.hb).items()}
        stats = {w.decode(): loads(v) for w, v in r.hgetall(K.livestats).items()}
        pipe = r.pipeline(transaction=False)
        for p in range(PARTITIONS):
            pipe.get(K.lease(p))
        owners = [o.decode() if o else None for o in pipe.execute()]
        pos = {int(p): v for p, v in r.hgetall(K.pos).items()}
        pipe = r.pipeline(transaction=False)
        for p in range(PARTITIONS):
            last = pos.get(p, b"0-0")
            pipe.xrange(K.ev(p), min=b"(" + last, count=2_000)
        lag = [len(x) for x in pipe.execute()]
        corr = r.get(K.corrstats)
        collector = r.get(K.collectorstats)
        workers = []
        for w, age in sorted(hb.items()):
            if age > 30:  # long gone; keep the table readable
                continue
            s = stats.get(w, {})
            workers.append({
                "id": w,
                "alive": age <= 1.5,
                "heartbeat_age_s": round(age, 2),
                "partitions": [p for p, o in enumerate(owners) if o == w],
                "events": s.get("events", 0),
                "busy_s": round(s.get("busy_s", 0.0), 2),
                "takeovers": s.get("takeovers", 0),
                "checkpoints": s.get("checkpoints", 0),
            })
        return {
            "redis": True,
            "partitions": PARTITIONS,
            "plan": live_plan().to_dict(),
            "workers": workers,
            "owners": owners,
            "lag_entries": lag,
            "correlator": loads(corr) if corr else None,
            "collector": loads(collector) if collector else None,
            "router": {"running": ROUTER.running, "rate": ROUTER.rate, "sent": ROUTER.sent, "loops": ROUTER.loops, "error": ROUTER.error},
        }
    except Exception as e:
        return {"redis": False, "error": f"{type(e).__name__}: {e}", "partitions": PARTITIONS, "workers": []}


@app.get("/live/alerts")
def live_alerts(limit: int = 50, format: str = "trace"):
    """`format=ocsf` returns OCSF 1.9 Detection Findings (class 2004) for
    other SIEMs to ingest; the default is TRACE's own compact shape."""
    try:
        entries = _r().xrevrange(K.alerts, count=max(1, min(limit, 500)))
    except Exception as e:
        raise HTTPException(503, f"broker unavailable: {e}")
    alerts = [loads(f[b"a"]) for _, f in entries]
    if format == "ocsf":
        return {"findings": [alert_to_ocsf(a) for a in alerts]}
    return {"alerts": alerts}


@app.post("/live/start", dependencies=[Depends(require_auth)])
def live_start(req: LiveStart):
    ROUTER.start(req.rate)
    return {"ok": True, "rate": ROUTER.rate}


@app.post("/live/stop", dependencies=[Depends(require_auth)])
def live_stop():
    ROUTER.stop.set()
    return {"ok": True}


@app.post("/live/kill-worker", dependencies=[Depends(require_auth)])
def kill_worker(req: KillRequest):
    _r().set(K.kill, (req.worker or "any").encode(), ex=30)
    return {"ok": True, "target": req.worker or "any"}


@app.post("/ingest", dependencies=[Depends(require_auth)])
def ingest(req: IngestRequest):
    """Real tool-call telemetry in (e.g. from the detection service's runs
    through the ToolHive gateway). Routed with the same partition function as
    everything else — one implementation of where a key lives."""
    plan = live_plan()
    records = []
    for d in req.events:
        if not all(f in d for f in ("id", "ts", "a", "s", "k")):
            raise HTTPException(400, "each event needs id, ts, a (agent), s (session), k (kind)")
        records.append((float(d["ts"]), str(d["s"]), str(d["a"]), dumps(d)))
    r = _r()
    pipe = r.pipeline(transaction=False)
    routed = route(
        records, partitions=PARTITIONS, partition_key=plan.partition_key, batch=64, disorder_s=0.0,
        send_batch=lambda p, payload, n, ingest: pipe.xadd(K.ev(p), {b"b": payload, b"n": n, b"i": repr(ingest)}, maxlen=STREAM_MAXLEN, approximate=True),
        send_watermark=lambda ts: None, send_eos=lambda: None, watermark_every=10**9,
    )
    pipe.execute()
    return {"ok": True, "events": routed["events"], "batches": routed["batches"]}


@app.get("/bench/results")
def bench_results():
    runs = sorted((p.name for p in RESULTS_DIR.glob("*") if (p / "results.json").exists()), reverse=True)
    latest = verification = None
    for name in runs:
        # Runs are saved as they go; an interrupted one stays incomplete until
        # resumed. Show the newest COMPLETE run with scaling data, and the
        # newest complete run with the verification experiment (E7) — a run
        # can be either or both.
        doc = json.loads((RESULTS_DIR / name / "results.json").read_text(encoding="utf-8"))
        if not doc.get("complete", True):
            continue
        exps = {r.get("experiment") for r in doc.get("records", [])}
        if latest is None and "E1" in exps:
            latest = {**_compact(doc), "name": name}
        if verification is None and "E7" in exps:
            verification = {**_compact(doc), "name": name}
        if latest and verification:
            break
    return {"runs": runs, "latest": latest, "verification": verification}


@app.get("/bench/results/{name}")
def bench_result(name: str):
    path = RESULTS_DIR / name / "results.json"
    if "/" in name or "\\" in name or ".." in name or not path.exists():
        raise HTTPException(404, "no such run")
    return _compact(json.loads(path.read_text(encoding="utf-8")))


def _compact(doc: dict) -> dict:
    """Drops per-worker detail and raw alert lists — the dashboard needs the
    numbers, not megabytes of evidence."""
    for rec in doc.get("records", []):
        rec.pop("worker_stats", None)
        rec.pop("accuracy", None)
        rec.pop("reference", None)
        rec.pop("sig", None)
    return doc


@app.post("/bench/run", dependencies=[Depends(require_auth)])
def bench_run(req: BenchRequest):
    global _bench_proc
    if _bench_proc and _bench_proc.poll() is None:
        raise HTTPException(409, "a benchmark is already running")
    cmd = [sys.executable, "-m", "trace_engine", "bench", "--preset", req.preset, "--redis", REDIS_URL]
    if req.experiments:
        cmd += ["--experiments", req.experiments]
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    log = _bench_log.open("w", encoding="utf-8")
    _bench_proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=Path(__file__).resolve().parents[1])
    return {"ok": True, "pid": _bench_proc.pid, "cmd": cmd[2:]}


@app.get("/bench/status")
def bench_status():
    running = bool(_bench_proc and _bench_proc.poll() is None)
    tail = ""
    if _bench_log.exists():
        tail = "\n".join(_bench_log.read_text(encoding="utf-8", errors="replace").splitlines()[-15:])
    return {"running": running, "exit_code": None if running or not _bench_proc else _bench_proc.returncode, "log_tail": tail}
