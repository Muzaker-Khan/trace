"""The pipeline's last stage, and the alert sink every mode shares."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from .catalog import Catalog
from .correlator import FactCorrelator
from .model import FLOW_INJECTED, FLOW_NAMED, Alert, Fact, Outbox, ToolEvent, loads
from .processor import PartitionProcessor, Plan, pseudonym
from .rekey import shard_partition
from .verification import VerificationLedger

# The verifier's position in the watermark table: it is one more input whose
# progress the correlator must wait for, since its verdicts can start a chain.
VERIFIER_PARTITION = -1


class AlertSink:
    """Deduplicating alert store.

    PDC(consistency): delivery into the sink is at-least-once (a recovered
    worker re-sends whatever it produced after its last checkpoint), and the
    sink is idempotent: alerts are keyed by a content-derived id, so a
    duplicate is counted and dropped. At-least-once + idempotent sink =
    exactly-once effect.
    """

    def __init__(self):
        self.alerts: dict[str, Alert] = {}
        self.duplicates = 0

    def add(self, alert: Alert, now: float | None = None) -> bool:
        aid = alert.aid
        if aid in self.alerts:
            self.duplicates += 1
            return False
        alert.sink_at = time.time() if now is None else now
        self.alerts[aid] = alert
        return True


class CorrelatorNode:
    """Merges every worker's output into one alert set.

    In `summary` it works out taint from the facts partitions shipped; in `central` it runs
    the full detection state machine over the enriched events partitions
    forwarded; in `local` it only collects alerts.

    PDC(serial-fraction): this stage is a single process in every parallel
    run, so whatever work it does per event is the serial part Amdahl's law
    charges against speedup. The strategies differ mainly in how much they
    push through here — `central` sends everything, `summary` only facts.
    """

    def __init__(self, plan: Plan, catalog: Catalog, partitions):
        self.plan = plan
        self.central = PartitionProcessor(-1, plan.as_global(), catalog) if plan.forwards_events() else None
        self.corr = plan.new_correlator() if plan.ships_facts() else None
        self.sink = AlertSink()
        self.partition_wm: dict[int, float] = {p: -math.inf for p in partitions}
        self.global_wm = -math.inf
        self.done: set[int] = set()
        self.messages_in = 0
        self.bytes_in = 0
        self.events_in = 0
        self.facts_in = 0
        self.worker_stats: list[dict] = []
        self.shard_stats: list[dict] = []
        self.verification: VerificationLedger | None = None

    def expect_verifier(self) -> None:
        self.verification = VerificationLedger()
        self.partition_wm[VERIFIER_PARTITION] = -math.inf

    def expect_shards(self, shards: int) -> None:
        for i in range(shards):
            self.partition_wm[shard_partition(i)] = -math.inf

    @property
    def finished(self) -> bool:
        return len(self.done) == len(self.partition_wm)

    def finish_verification(self) -> list:
        """Compare the verifier's verdicts with the alerts workers claimed;
        returns the disagreement + recovered alerts (also put in the sink)."""
        if self.verification is None:
            return []
        claimed = {a.eids[0] for a in self.sink.alerts.values() if a is not None and a.rule == "response_injection"}
        new = self.verification.finish(claimed, time.time())
        now = time.time()
        for a in new:
            self.sink.add(a, now)
        return new

    def on_message(self, raw: bytes) -> None:
        self.messages_in += 1
        self.bytes_in += len(raw)
        self.on_dict(loads(raw))

    def on_dict(self, msg: dict) -> None:
        new: list[Alert] = [Alert.from_wire(a) for a in msg.get("al", ())]

        if self.corr is not None:
            ingest = msg.get("i", 0.0)
            for f in msg.get("fa", ()):
                self.facts_in += 1
                self.corr.add(Fact.from_wire(f, ingest), new)

        if self.central is not None and msg.get("ev"):
            out = Outbox()
            ingest = msg.get("i", 0.0)
            for e in msg["ev"]:
                self.events_in += 1
                self.central.process(ToolEvent.from_wire(e), out, ingest)
            new.extend(out.alerts)

        # PDC(synchronization): the global watermark is the minimum over
        # every partition's in-band watermark — event time is only "done"
        # once the slowest partition has passed it.
        for p, ts in msg.get("wm", {}).items():
            p = int(p)
            if ts > self.partition_wm.get(p, -math.inf):
                self.partition_wm[p] = ts
        for p in msg.get("eos", ()):
            self.partition_wm[int(p)] = math.inf
            self.done.add(int(p))
        if msg.get("st"):
            self.worker_stats.append(msg["st"])
        if msg.get("sh"):
            self.shard_stats.append(msg["sh"])
        if self.verification is not None and "vf" in msg:
            self.verification.add(msg["vf"], msg.get("vc", 0), msg.get("vb", 0.0))
            # The verifier's verdict is evidence like any other: it taints the
            # session, so chains a dishonest worker hid are found downstream.
            # Facts the worker reports don't depend on its own verdicts.
            if self.corr is not None:
                for rec in msg["vf"]:
                    self.facts_in += 1
                    self.corr.add(Fact(FLOW_INJECTED, rec[1], rec[2], rec[4], rec[0], "", time.time()), new)
                    for dest in rec[7]:
                        value = pseudonym(self.plan.pseudonym_key, dest) if self.plan.pseudonym_key else dest
                        self.corr.add(Fact(FLOW_NAMED, rec[1], rec[2], rec[4], rec[0], value, time.time()), new)

        gw = min(self.partition_wm.values()) if self.partition_wm else math.inf
        if gw > self.global_wm:
            self.global_wm = gw
            if self.corr is not None:
                self.corr.advance(gw)
            if self.central is not None:
                self.central.advance_watermark(gw)

        now = time.time()
        for a in new:
            self.sink.add(a, now)

    def snapshot(self, max_ids: int = 20_000) -> dict:
        """PDC(fault-tolerance): the correlator's own checkpoint — buffered
        facts, per-partition watermarks and the most recent alert ids (so a
        restarted sink still recognises duplicates). Without it the
        correlator was the one stage whose state a crash lost."""
        return {
            "corr": self.corr.snapshot() if self.corr is not None else None,
            "central": self.central.snapshot() if self.central is not None else None,
            "wm": {str(p): (None if ts == -math.inf else (1e300 if ts == math.inf else ts)) for p, ts in self.partition_wm.items()},
            "ids": list(self.sink.alerts)[-max_ids:],
            "dups": self.sink.duplicates,
        }

    def restore(self, snap: dict) -> None:
        if snap.get("corr") is not None and self.corr is not None:
            self.corr = FactCorrelator.restore(snap["corr"], origin="correlator")
        if snap.get("central") is not None and self.central is not None:
            self.central = PartitionProcessor.restore(snap["central"], self.plan.as_global(), self.central.catalog)
        for p, ts in (snap.get("wm") or {}).items():
            self.partition_wm[int(p)] = -math.inf if ts is None else (math.inf if ts >= 1e300 else ts)
        self.global_wm = min(self.partition_wm.values()) if self.partition_wm else -math.inf
        for aid in snap.get("ids", ()):
            self.sink.alerts[aid] = None  # seen-marker: enough for duplicate detection
        self.sink.duplicates = snap.get("dups", 0)

    def stats(self) -> dict:
        return {
            "messages_in": self.messages_in,
            "bytes_in": self.bytes_in,
            "events_in": self.events_in,
            "facts_in": self.facts_in,
            "duplicate_facts": self.corr.duplicate_facts if self.corr else 0,
            "duplicate_alerts": self.sink.duplicates,
            "peak_buffered": self._correlator().peak_buffered if self._correlator() else 0,
            "tainted_records": self._correlator().tainted_records() if self._correlator() else 0,
            "shards": self.shard_stats,
        }

    def _correlator(self):
        return self.corr if self.corr is not None else (self.central.local if self.central is not None else None)


@dataclass
class RunResult:
    mode: str  # sequential | parallel | distributed
    strategy: str
    partition_key: str
    workers: int
    partitions: int
    batch: int
    events: int
    elapsed_s: float
    alerts: list = field(default_factory=list)  # Alert.to_wire() dicts
    worker_stats: list = field(default_factory=list)
    comm: dict = field(default_factory=dict)  # bytes/messages per channel
    correlator: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "strategy": self.strategy,
            "partition_key": self.partition_key,
            "workers": self.workers,
            "partitions": self.partitions,
            "batch": self.batch,
            "events": self.events,
            "elapsed_s": self.elapsed_s,
            "alerts": self.alerts,
            "worker_stats": self.worker_stats,
            "comm": self.comm,
            "correlator": self.correlator,
            "extra": self.extra,
        }
