"""Distributed runtime: workers that share nothing but a Redis broker.

Every worker could be on a different host — they never touch each other's
memory, files or processes; all coordination goes through these keys (every
key is prefixed with the run id, so concurrent runs never collide):

  {run}:ev:{p}     partition p's input stream: event batches, watermarks, end-of-stream
  {run}:out        every worker's output, consumed by the correlator
  {run}:lease:{p}  current owner of partition p (worker id, with a TTL)
  {run}:ckpt:{p}   partition p's last checkpoint: processor state + stream offset
  {run}:hb         heartbeats (hash: worker id -> unix time)
  {run}:processed  events processed per worker (flow control)
  {run}:pos        last processed offset per partition (to measure replay on takeover)
  {run}:ready/go/done, {run}:takeovers, {run}:stats — harness bookkeeping

PDC(partitioning, load-balancing): a Redis consumer group hands each entry to
whichever consumer is free, which would scatter one session's events across
workers and break keyed state. So the stream is split Kafka-style instead:
one stream per logical partition, each owned by exactly one worker at a time.

PDC(fault-tolerance): ownership is a lease. A worker that stops renewing
(crash, network partition, GC pause) loses its partitions when the lease
expires; survivors see its heartbeat go stale, recompute the assignment and
take its partitions over by restoring the last checkpoint and replaying the
stream from the checkpointed offset. Replay re-sends some output; every
alert and fact has a content-derived id, so the sink drops the repeats —
at-least-once processing with an exactly-once effect on the alert set.

PDC(fault-tolerance): the broker can fail too. Every client retries through an
outage, and each worker notices a restart because the broker's run id changes. It
can't tell which of its acknowledged writes survived, so it goes back to its last
checkpoint and replays, and the sink drops whatever turns out to be a repeat. What
a restart can still lose depends on the broker's durability setting, which
benchmarks/broker_failure.py measures: with `appendfsync always` nothing, because
every write is on disk before it is acknowledged.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import queue
import secrets
import threading
import time
import uuid

from .catalog import Catalog
from .model import Outbox, ToolEvent, dumps, loads
from .node import CorrelatorNode, RunResult
from .partitioning import balanced_rendezvous
from .processor import PartitionProcessor, Plan
from .router import route

DEFAULT_REDIS_URL = os.environ.get("TRACE_REDIS_URL", "redis://127.0.0.1:6380/0")
BROKER_RETRIES = 120  # with the backoff's 1 s cap: rides out about two minutes of outage
THROTTLE_MAX_WAIT_S = 10.0

# Renew the lease only if we still own it.
_RENEW = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return 0
"""
# PDC(coordination, fault-tolerance): a fenced checkpoint. The ownership check
# and the write happen in one atomic script, so a worker that has lost its
# lease (and doesn't know it yet) can never overwrite the checkpoint of the
# worker that took over — the classic fencing-token problem, solved by
# making "am I still the owner?" and "write" a single step on the broker.
_CHECKPOINT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('SET', KEYS[2], ARGV[2])
  return 1
end
return 0
"""
_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


def _redis(url: str):
    import redis  # imported here so the sequential/parallel modes need no broker client
    from redis.backoff import ExponentialBackoff
    from redis.exceptions import BusyLoadingError, ConnectionError, TimeoutError
    from redis.retry import Retry

    return redis.Redis.from_url(url, decode_responses=False, retry=Retry(ExponentialBackoff(cap=1.0, base=0.05), BROKER_RETRIES), retry_on_error=[BusyLoadingError, ConnectionError, TimeoutError])


class Keys:
    def __init__(self, run: str):
        self.run = run

    def ev(self, p: int) -> str:
        return f"{self.run}:ev:{p}"

    def lease(self, p: int) -> str:
        return f"{self.run}:lease:{p}"

    def ckpt(self, p: int) -> str:
        return f"{self.run}:ckpt:{p}"

    @property
    def out(self) -> str:
        return f"{self.run}:out"

    def __getattr__(self, name: str) -> str:  # hb, processed, ready, go, done, takeovers, stats
        return f"{self.run}:{name}"


class DistributedWorker:
    """One worker process's view of the cluster."""

    def __init__(
        self,
        url: str,
        run: str,
        plan: Plan,
        partitions: int,
        name: str,
        *,
        ckpt_every: int = 20,
        lease_ms: int = 1500,
        heartbeat_s: float = 0.25,
        read_count: int = 2,
    ):
        self.r = _redis(url)
        self.k = Keys(run)
        self.plan = plan
        self.partitions = partitions
        # A fresh id per incarnation: a restarted worker is a NEW member, so
        # nothing it does can be confused with its previous life's leases.
        self.me = f"{name}-{os.getpid()}-{secrets.token_hex(2)}"
        self.catalog = Catalog()
        self.enrich_only = plan.forwards_events()
        self.ckpt_every = ckpt_every
        self.lease_ms = lease_ms
        self.heartbeat_s = heartbeat_s
        self.read_count = read_count
        self.procs: dict[int, PartitionProcessor] = {}
        self.offsets: dict[int, bytes] = {}
        self.since_ckpt: dict[int, int] = {}
        self.started = False  # set at the start line; acquisitions after it are takeovers
        self.broker_id = self.r.info("server")["run_id"]
        self._renew = self.r.register_script(_RENEW)
        self._checkpoint = self.r.register_script(_CHECKPOINT)
        self._release = self.r.register_script(_RELEASE)
        self.stats = {
            "worker": self.me,
            "events": 0,
            "entries": 0,
            "busy_s": 0.0,
            "msgs_out": 0,
            "bytes_out": 0,
            "bytes_in": 0,
            "checkpoints": 0,
            "checkpoint_bytes": 0,
            "checkpoint_s": 0.0,
            "takeovers": 0,
            "broker_restarts": 0,
        }

    # --- membership, leases, checkpoints ------------------------------------

    def heartbeat(self) -> None:
        """PDC(fault-tolerance): failure detection by heartbeat timeout — the
        only failure signal available in an asynchronous system, and why a
        dead worker and a very slow one look identical for lease_ms."""
        self.r.hset(self.k.hb, self.me, time.time())

    def live_members(self) -> list[str]:
        cutoff = time.time() - self.lease_ms / 1000.0
        return sorted(w.decode() for w, t in self.r.hgetall(self.k.hb).items() if float(t) >= cutoff)

    def _check_broker(self) -> None:
        now = self.r.info("server")["run_id"]
        if now != self.broker_id:
            self.broker_id = now
            self.stats["broker_restarts"] += 1
            for p in list(self.procs):
                self._drop(p)  # back to the last durable state; rebalance restores it

    def rebalance(self) -> None:
        self._check_broker()
        owners = balanced_rendezvous(self.partitions, self.live_members())
        mine = {p for p, w in owners.items() if w == self.me}
        for p in [p for p in self.procs if p not in mine]:
            self.checkpoint(p)
            self._release(keys=[self.k.lease(p)], args=[self.me])
            self._drop(p)
        for p in list(self.procs):
            if not self._renew(keys=[self.k.lease(p)], args=[self.me, self.lease_ms]):
                self._drop(p)  # lost it (we were too slow): someone else owns it now
        for p in sorted(mine - self.procs.keys()):
            if self.r.set(self.k.lease(p), self.me, nx=True, px=self.lease_ms):
                self._restore(p)

    def _restore(self, p: int) -> None:
        raw = self.r.get(self.k.ckpt(p))
        if raw:
            ck = loads(raw)
            self.procs[p] = PartitionProcessor.restore(ck["state"], self.plan, self.catalog, enrich_only=self.enrich_only)
            self.offsets[p] = ck["offset"].encode()
        else:
            ck = None
            self.procs[p] = PartitionProcessor(p, self.plan, self.catalog, enrich_only=self.enrich_only)
            self.offsets[p] = b"0-0"
        self.since_ckpt[p] = 0
        if self.started:
            # A takeover mid-run: someone else owned p. Everything between the
            # checkpoint and the last offset the old owner processed is about
            # to be processed a second time — the price of the checkpoint
            # interval, measured here.
            last = self.r.hget(self.k.pos, str(p))
            # Stream ids don't compare correctly as strings ("5-10" < "5-9"),
            # so let XRANGE decide: min > max simply returns nothing.
            replay = len(self.r.xrange(self.k.ev(p), min=b"(" + self.offsets[p], max=last)) if last else 0
            self.stats["takeovers"] += 1
            self.r.ltrim(self.k.takeovers, -500, -1)  # bounded in live mode, which never ends
            self.r.rpush(
                self.k.takeovers,
                dumps(
                    {
                        "partition": p,
                        "by": self.me,
                        "from_checkpoint_of": ck.get("by") if ck else None,
                        "at": time.time(),
                        "offset": self.offsets[p].decode(),
                        "replay_entries": replay,
                    }
                ),
            )

    def _drop(self, p: int) -> None:
        self.procs.pop(p, None)
        self.offsets.pop(p, None)
        self.since_ckpt.pop(p, None)

    def checkpoint(self, p: int) -> None:
        t = time.perf_counter()
        data = dumps({"state": self.procs[p].snapshot(), "offset": self.offsets[p].decode(), "by": self.me})
        if self._checkpoint(keys=[self.k.lease(p), self.k.ckpt(p)], args=[self.me, data]):
            self.stats["checkpoints"] += 1
            self.stats["checkpoint_bytes"] += len(data)
            self.since_ckpt[p] = 0
        else:
            self._drop(p)  # fenced out: another worker owns p now
        self.stats["checkpoint_s"] += time.perf_counter() - t

    # --- processing ------------------------------------------------------------

    def step(self, block_ms: int = 100) -> int:
        """Read and process a bounded slice of what is pending.

        PDC(granularity, fault-tolerance): a step is bounded in *time*, not
        just in entries. Heartbeats and lease renewals run between steps, so
        a step that outlives the lease makes a perfectly healthy worker look
        dead — it loses its own partitions mid-step, re-acquires them,
        restores the last checkpoint and replays, over and over. This
        happened: one worker owning all 32 partitions read 2 x 32 x 64 =
        ~4,000 events per step, which took longer than the 1.5 s lease on a
        throttled CPU. Entries left unprocessed when the budget runs out are
        simply read again next step (offsets only advance past processed
        entries)."""
        if not self.procs:
            time.sleep(block_ms / 1000.0)
            return 0
        resp = self.r.xread({self.k.ev(p): self.offsets[p] for p in self.procs}, count=self.read_count, block=block_ms)
        if not resp:
            return 0
        t = time.perf_counter()
        deadline = t + self.lease_ms / 1000.0 / 4
        pipe = self.r.pipeline(transaction=False)
        touched: list[int] = []
        events = 0
        out_of_time = False
        for stream, entries in resp:
            p = int(stream.rsplit(b":", 1)[1])
            proc = self.procs.get(p)
            if proc is None:
                continue
            for entry_id, fields in entries:
                if time.perf_counter() > deadline:
                    out_of_time = True
                    break
                events += self._handle(p, proc, fields, pipe)
                self.offsets[p] = entry_id
                self.since_ckpt[p] += 1
                self.stats["entries"] += 1
                if p not in touched:
                    touched.append(p)
            if out_of_time:
                break
        if events:
            pipe.hincrby(self.k.processed, self.me, events)
        if touched:
            pipe.hset(self.k.pos, mapping={str(p): self.offsets[p] for p in touched if p in self.offsets})
        # Output first, checkpoint second: a crash between the two replays
        # output that was already sent (harmless, deduplicated) rather than
        # skipping output that never was (an alert lost for good).
        pipe.execute()
        for p in touched:
            if p in self.procs and self.since_ckpt[p] >= self.ckpt_every:
                self.checkpoint(p)
        self.stats["busy_s"] += time.perf_counter() - t
        self.stats["events"] += events
        return events

    def _handle(self, p: int, proc: PartitionProcessor, fields: dict, pipe) -> int:
        if b"b" in fields:
            payload = fields[b"b"]
            ingest = float(fields[b"i"])
            self.stats["bytes_in"] += len(payload)
            out = Outbox()
            n = 0
            for d in loads(payload):
                proc.process(ToolEvent.from_wire(d), out, ingest)
                n += 1
            if not out.empty():
                msg: dict = {"w": self.me, "i": ingest}
                if out.alerts:
                    msg["al"] = [a.to_wire() for a in out.alerts]
                if out.facts:
                    msg["fa"] = [f.to_wire() for f in out.facts]
                if out.events:
                    msg["ev"] = [e.to_wire() for e in out.events]
                self._ship(pipe, msg)
            return n
        if b"wm" in fields:
            ts = float(fields[b"wm"])
            proc.advance_watermark(ts)
            self._ship(pipe, {"w": self.me, "wm": {str(p): ts}})
        elif b"eos" in fields:
            self._ship(pipe, {"w": self.me, "eos": [p]})
        return 0

    def _ship(self, pipe, msg: dict) -> None:
        raw = dumps(msg)
        self.stats["msgs_out"] += 1
        self.stats["bytes_out"] += len(raw)
        pipe.xadd(self.k.out, {b"m": raw})


def worker_main(url: str, run: str, plan_d: dict, partitions: int, name: str, expected: int, opts: dict) -> None:
    w = DistributedWorker(url, run, Plan.from_dict(plan_d), partitions, name, **opts)
    w.heartbeat()
    # Settle membership before the clock starts, so the timed region measures
    # processing, not the cluster forming.
    deadline = time.time() + 30
    while len(w.live_members()) < expected and time.time() < deadline:
        time.sleep(0.05)
        w.heartbeat()
    w.rebalance()
    w.r.incr(w.k.ready)
    # PDC(synchronization): a distributed barrier on the broker — every
    # process announces itself on `ready`, then blocks until the driver
    # releases `go`. No shared memory is involved, so it works across hosts.
    w.r.blpop([w.k.go], timeout=60)
    w.started = True
    last_beat = 0.0
    while True:
        now = time.time()
        if now - last_beat >= w.heartbeat_s:
            if w.r.exists(w.k.done):
                break
            w.heartbeat()
            w.rebalance()
            last_beat = now
        w.step()
    w.r.hset(w.k.stats, w.me, dumps(w.stats))


def correlator_main(url: str, run: str, plan_d: dict, partitions: int, res_q) -> None:
    r = _redis(url)
    k = Keys(run)
    node = CorrelatorNode(Plan.from_dict(plan_d), Catalog(), range(partitions))
    r.incr(k.ready)
    r.blpop([k.go], timeout=60)
    last = b"0-0"
    busy = 0.0
    while not node.finished:
        resp = r.xread({k.out: last}, count=512, block=200)
        if not resp:
            continue
        t = time.perf_counter()
        for _, entries in resp:
            for entry_id, fields in entries:
                node.on_message(fields[b"m"])
                last = entry_id
        busy += time.perf_counter() - t
    res_q.put(
        {
            "alerts": [a.to_wire() for a in node.sink.alerts.values()],
            "stats": {**node.stats(), "busy_s": busy},
            "finished_at": time.time(),
        }
    )


def _cleanup(r, run: str) -> None:
    keys = list(r.scan_iter(match=f"{run}:*", count=1000))
    for i in range(0, len(keys), 500):
        r.delete(*keys[i : i + 500])


def run_distributed(
    workload,
    plan: Plan,
    *,
    workers: int,
    partitions: int = 32,
    batch: int = 64,
    watermark_every: int = 4096,
    url: str = DEFAULT_REDIS_URL,
    ckpt_every: int = 20,
    max_inflight: int = 20_000,
    kill_worker_at: float | None = None,
    rate: float | None = None,
    broker_fault=None,
    broker_fault_at: float = 0.4,
    run_id: str | None = None,
    spawn_workers: bool = True,
) -> RunResult:
    """Runs the pipeline as W worker processes + 1 correlator process that
    talk only through Redis. `kill_worker_at` (0..1) hard-kills worker 0
    after that fraction of the stream has been routed (fault injection).
    `broker_fault` is called once that share of the stream has been processed.
    With `spawn_workers` off, the workers are started elsewhere under `run_id`
    (benchmarks/cluster.py), possibly on other machines."""
    if partitions < workers:
        raise ValueError("need at least one partition per worker")
    if plan.strategy == "rekey":
        raise ValueError("the rekey baseline runs in the parallel runtime only")
    r = _redis(url)
    r.ping()
    started_broker = r.info("server")["run_id"]
    run = run_id or f"trace:{uuid.uuid4().hex[:10]}"
    k = Keys(run)
    ctx = mp.get_context("spawn")
    res_q = ctx.Queue()  # harness-only: hands the final result back to this driver
    opts = {"ckpt_every": ckpt_every}
    plan_d = plan.to_dict()
    procs = [
        ctx.Process(target=worker_main, args=(url, run, plan_d, partitions, f"w{i}", workers, opts), name=f"trace-dworker-{i}", daemon=True)
        for i in range(workers if spawn_workers else 0)
    ]
    corr = ctx.Process(target=correlator_main, args=(url, run, plan_d, partitions, res_q), name="trace-dcorrelator", daemon=True)
    for p in (*procs, corr):
        p.start()

    try:
        deadline = time.time() + 60
        while int(r.get(k.ready) or 0) < workers + 1:
            if time.time() > deadline:
                raise RuntimeError("distributed workers did not become ready (is Redis reachable from them?)")
            time.sleep(0.05)
        pipe = r.pipeline(transaction=False)
        pending = 0
        routed_events = 0
        killed = {"at": None, "pid": None}
        total = len(workload.records)

        def flush_pipe() -> None:
            nonlocal pending
            if pending:
                pipe.execute()
                pending = 0

        def throttle() -> None:
            # PDC(backpressure): credit-based flow control. The broker would
            # happily buffer the whole stream; capping events in flight keeps
            # memory bounded and makes the router feel the workers' speed. The
            # wait is bounded, because a broker that lost its data also lost
            # these counters, and they can never catch up.
            deadline = time.monotonic() + THROTTLE_MAX_WAIT_S
            while time.monotonic() < deadline:
                done = sum(int(v) for v in r.hgetall(k.processed).values())
                if routed_events - done <= max_inflight:
                    return
                time.sleep(0.005)

        def send_batch(p: int, payload: bytes, n: int, ingest: float) -> None:
            nonlocal pending, routed_events
            pipe.xadd(k.ev(p), {b"b": payload, b"n": n, b"i": repr(ingest)})
            pending += 1
            routed_events += n
            if pending >= 32:
                flush_pipe()
                throttle()

        def fault_injector() -> None:
            # Kills worker 0 once the cluster has PROCESSED the given share of
            # the stream (not routed — the router can run far ahead), so the
            # victim dies holding real, un-checkpointed work.
            mon = _redis(url)
            while killed["at"] is None and not stop.is_set():
                done = sum(int(v) for v in mon.hgetall(k.processed).values())
                if done >= kill_worker_at * total:
                    victim = procs[0]
                    victim.kill()  # SIGKILL / TerminateProcess: no cleanup, no final checkpoint
                    killed.update(at=time.time(), pid=victim.pid, processed=done)
                    return
                time.sleep(0.005)

        def broker_injector() -> None:
            mon = _redis(url)
            while not stop.is_set():
                if sum(int(v) for v in mon.hgetall(k.processed).values()) >= broker_fault_at * total:
                    broker_fault()
                    return
                time.sleep(0.005)

        stop = threading.Event()
        injector = None
        if broker_fault is not None:
            threading.Thread(target=broker_injector, name="trace-broker-fault", daemon=True).start()
        if kill_worker_at is not None:
            injector = threading.Thread(target=fault_injector, name="trace-fault-injector", daemon=True)
            injector.start()

        def send_watermark(ts: float) -> None:
            nonlocal pending
            for p in range(partitions):
                pipe.xadd(k.ev(p), {b"wm": repr(ts)})
                pending += 1
            flush_pipe()

        def send_eos() -> None:
            nonlocal pending
            for p in range(partitions):
                pipe.xadd(k.ev(p), {b"eos": b"1"})
                pending += 1
            flush_pipe()

        for _ in range(workers + 1):
            r.lpush(k.go, b"1")
        t0 = time.perf_counter()
        routed = route(
            workload.records,
            partitions=partitions,
            partition_key=plan.partition_key,
            batch=batch,
            disorder_s=workload.spec.disorder_s,
            send_batch=send_batch,
            send_watermark=send_watermark,
            send_eos=send_eos,
            watermark_every=watermark_every,
            rate=rate,
        )
        # A broker that lost its data also lost the end-of-stream markers, and the
        # run would wait for them forever. So if it comes back with a new identity,
        # say it again: the run then finishes with what survived, and the loss shows
        # up in the alert set, where it can be measured, instead of as a hang.
        broker_id = started_broker
        deadline = time.monotonic() + 600
        while True:
            try:
                result = res_q.get(timeout=1.0)
                break
            except queue.Empty:
                if time.monotonic() > deadline:
                    raise
                now_id = r.info("server")["run_id"]
                if now_id != broker_id:
                    broker_id = now_id
                    send_eos()
        elapsed = time.perf_counter() - t0
        stop.set()
        r.set(k.done, b"1")
        for p in procs:
            p.join(timeout=15)
        if not spawn_workers:
            # Not our children, so there is nothing to join: a worker's stats appear
            # once it has seen `done`. Cleaning up sooner would hide `done` from it.
            wait_until = time.monotonic() + 30
            while r.hlen(k.stats) < workers and time.monotonic() < wait_until:
                time.sleep(0.05)
        corr.join(timeout=15)
        worker_stats = [json.loads(v) for v in r.hgetall(k.stats).values()]
        takeovers = [json.loads(v) for v in r.lrange(k.takeovers, 0, -1)]
    finally:
        for p in (*procs, corr):
            if p.is_alive():
                p.kill()
        _cleanup(r, run)

    recovery = None
    if killed["at"] is not None:
        recovery = {
            "killed_pid": killed["pid"],
            "killed_at": killed["at"],
            "processed_at_kill": killed.get("processed"),
            "takeovers": takeovers,
            "replayed_entries": sum(t.get("replay_entries", 0) for t in takeovers),
            # Kill -> last partition back under an owner: failure detection
            # (lease expiry) plus restore. The dominant term is lease_ms.
            "recovery_s": round(max(t["at"] for t in takeovers) - killed["at"], 3) if takeovers else None,
        }
    return RunResult(
        mode="distributed",
        strategy=plan.strategy,
        partition_key=plan.partition_key,
        workers=workers,
        partitions=partitions,
        batch=batch,
        events=len(workload.records),
        elapsed_s=elapsed,
        alerts=result["alerts"],
        worker_stats=sorted(worker_stats, key=lambda s: s["worker"]),
        comm={
            "router_to_workers_bytes": routed["bytes"],
            "router_to_workers_msgs": routed["batches"],
            "workers_to_correlator_bytes": sum(s["bytes_out"] for s in worker_stats),
            "workers_to_correlator_msgs": sum(s["msgs_out"] for s in worker_stats),
        },
        correlator=result["stats"],
        extra={"ckpt_every": ckpt_every, "recovery": recovery, "rate": rate, "broker": url.rsplit("@", 1)[-1]},
    )
