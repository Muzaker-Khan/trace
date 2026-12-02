# TRACE correlation engine — parallel & distributed architecture

TRACE (Tool Risk Analysis, Correlation, and Enforcement) monitors AI agents that use MCP tools. This
document covers its **parallel and distributed core**: the correlation engine in `engine/`, which turns a
continuous stream of MCP tool-call telemetry into alerts. The experiments are in [EXPERIMENTS.md](EXPERIMENTS.md)
and the correctness argument is in [THEOREM.md](THEOREM.md).

## 1. Why the engine is parallel and distributed

Before this engine, TRACE only analysed scripted scenarios, one at a time, at tiny volume. A SIEM has to keep up with every tool call from every agent,
and the attacks that matter most cannot be seen in one event or even one session:

| Attack shape | What has to be joined | Correlation key |
|---|---|---|
| Poisoned tool response → credential read → exfiltration, one task | events of one agent task | **session** |
| Injection in one task, credential read there, exfiltration from a *later* task (delayed trigger, ATLAS AML.T0094) | events of different sessions of one agent | **agent** |
| Agent A ingests an injection and writes a shared file in innocuous wording; agent B reads it and exfiltrates (cross-agent taint, AML.T0099) | events of different agents | **resource** |

Splitting the stream across workers is what makes throughput scale — and it is also exactly what breaks the
second and third rows, because their events land on different workers. The engine's design is about getting the
speed of partitioning without losing those chains.

## 2. Pipeline

```mermaid
flowchart LR
  subgraph ingest["ingest (router)"]
    R["router<br/>hash(key) mod P<br/>batching + watermarks"]
  end
  subgraph workers["W partition workers (shared-nothing)"]
    W1["worker 1<br/>owns partitions {..}"]
    W2["worker 2"]
    Wn["worker W"]
  end
  C["correlator<br/>fact joins + alert sink"]
  R -- "P keyed streams" --> W1 & W2 & Wn
  W1 & W2 & Wn -- "local alerts + facts + watermarks" --> C
  C --> A["alerts (deduplicated)"]
```

1. **Router (ingest).** Assigns each event to partition `hash(key) mod P` (P = 32 logical partitions, more than
   the worker count — over-partitioning), batches events per partition, and periodically sends an in-band
   **watermark** (max event time seen − bounded disorder). Stable hashing (BLAKE2b), because Python's `hash()` is
   salted per process.
2. **Partition workers.** Each partition is owned by exactly one worker. For every event the worker runs TRACE's
   *existing* detection logic — the scanner's injection analyser over tool responses, the detection service's chain
   rules and IADS (imported, not copied: `trace_engine/shared.py`). Session-keyed rules fire locally. For rules whose
   events may live in other partitions, the worker emits compact **facts** instead of forwarding events.
3. **Correlator.** Joins facts by agent and by resource (symmetric hash joins with watermark-driven eviction),
   deduplicates every alert by a content-derived id, and is the single sink.

The same `PartitionProcessor` class runs in every mode, so modes differ only in how events reach it:

| Mode | Processes | Communication | File |
|---|---|---|---|
| sequential | 1 | none — the reference (T1) and correctness oracle | `sequential.py` |
| parallel | router + W workers + correlator, one machine | bounded `multiprocessing` queues (pipes) | `parallel.py` |
| distributed | same roles, any number of hosts/containers | Redis Streams only — nothing shared but the broker | `distributed.py` |

## 3. The core idea: partition-aware rule placement + fact exchange

A join can run inside one partition only if the partitioning key **determines** the join key (the co-partitioning
condition from distributed query processing). Every session belongs to one agent, so:

| Partition by | Covers session rules | Covers agent rules | Covers resource rules |
|---|---|---|---|
| session | yes | no | no |
| agent | yes | yes | no |
| (global — one partition) | yes | yes | yes |

`processor.Plan` encodes this. Five designs are compared:

- **local** — every partition evaluates every rule on its own partial view. Fast, and silently wrong: a chain whose
  events landed in different partitions is missed. Predicted recall for a two-session chain under random hashing
  is ≈ 1/P.
- **central** — partitions only do the expensive per-event analysis and ship *every* event (verdict attached,
  response text stripped) to one correlator that runs all stateful rules. Complete. Every event crosses the network
  and the correlator is a serial stage (Amdahl).
- **thin** — central with a forwarding filter: each event is stripped to the fields a rule reads. Also complete.
  Filter further, by moving the single-session rules out to the workers, and what remains is **summary**.
- **rekey** — what a stream-processing framework gives directly: a second stage of shards keyed by agent and by
  resource (`rekey.py`). No single correlator, and the least traffic of the designs. Each stage is one join, so
  it is complete for one hop and loses every longer chain.
- **summary** (proposed) — workers run the rules that need only one session, and report **what flowed where** in five
  kinds of fact. They don't judge the facts, since whether a session is tainted can depend on sessions they have never
  seen. The correlator works out taint as a monotone fixed point:

  ```
  tainted(S, t)     :- injected(S, t).
  tainted(S, t)     :- read(S, R, t), tainted_res(R, t0), t0 < t <= t0 + W_res.
  tainted_res(R, t) :- write(S, R, t), tainted(S, t0), t0 < t.
  ```

  Shared files, agent inboxes and memory entries are all resources here (`catalog.flow_of`), so taint moves through
  each by the same rules, over any number of hops. A session's reads are held back until it writes, reads a
  credential or sends something out, because a session that does none of those can't pass taint on: a semi-join
  reduction.

**The guarantee and its assumptions are in [`THEOREM.md`](THEOREM.md).** In short: for positive rules over these facts,
with alert ids determined by the rule's head, the result doesn't depend on division or delivery order (CALM). The
assumptions are checked by property tests against an independent brute-force definition, and `mutation_check.py`
shows the tests catch planted bugs.

## 4. Time, ordering and determinism

- Events of one session arrive in order (one agent emits them sequentially); across sessions, delivery is
  out of order by up to `disorder_s`.
- **Watermarks** travel in-band behind the events they cover, so a worker that forwards a watermark has provably
  processed everything before it. The correlator's global watermark is the **minimum** over all partitions.
- Each fact is kept exactly as long as a future fact could still join with it (`correlator._expiry`): every fact
  arriving after watermark *w* has event time ≥ *w*, so e.g. an `egress_external` fact can be dropped once
  *w* passes its own time (a matching credential access must precede it). State stays bounded; results do not
  depend on arrival order (tested: `test_fact_join_is_order_independent`).
- Alert and fact ids are hashes of *what* was detected and *which events* proved it, so the same alert found twice
  — by replay, or by two paths — is one alert.

## 5. Fault tolerance (distributed mode)

| Mechanism | How | Where |
|---|---|---|
| Ownership | partition `p` is owned by whoever holds lease `{run}:lease:{p}` (Redis key with TTL) | `DistributedWorker.rebalance` |
| Failure detection | heartbeats; a worker silent for `lease_ms` (1.5 s) is presumed dead | `heartbeat`, `live_members` |
| Assignment | bounded-load rendezvous hashing over the live members: balanced, and a failure mostly moves only the dead worker's partitions; every worker computes the same map with no coordinator | `partitioning.balanced_rendezvous` |
| Checkpoint | every `ckpt_every` entries: processor state + stream offset, written by a Lua script that first checks the writer still owns the lease (**fencing** — a worker that lost its lease can't overwrite its successor's checkpoint) | `checkpoint`, `_CHECKPOINT` |
| Takeover | survivor acquires the lease, restores the checkpoint, replays the stream from the checkpointed offset | `_restore` |
| Exactly-once effect | output is shipped *before* the checkpoint is written, so a crash can only cause re-sending, never loss; the sink drops duplicates by id | `step`, `AlertSink` |

Measured, not just claimed: experiment E5 hard-kills a worker (`TerminateProcess`/SIGKILL, no cleanup) after 40 %
of the stream has been processed and checks that the alert set is still identical to the sequential run.

The **correlator** checkpoints too (live mode): join state, per-partition watermarks, recent alert ids and its
stream offset, written every 5 s **in the same Redis transaction** as the alerts it publishes. A restarted
correlator resumes from there, so a chain whose two halves straddle the restart is still found
(`test_correlator_restart_keeps_half_matched_chains`, `test_live_correlator_publishes_checkpoints_and_restores`).

**Not tolerated (stated limits):** loss of the Redis broker (single instance, no persistence — Stage B wants
replication); clock skew across hosts beyond the lease time (heartbeats use wall clock).

## 5a. Risk-proportional verification of detection workers

Crash faults are handled above. A different fault is a worker that keeps running but lies — for example a detector
corrupted by the very content it analyses. Replicating every task would catch it at 100 % extra work;
risk-proportional verification checks only what matters, with a floor:

- the **router** — the trusted tier — scores each event from cheap byte-level features (injection-shaped markers in
  the response) before any worker sees it;
- risky content is always sent, as a copy, to an independent **verifier** process; everything else with
  probability *q* (the audit floor, so an attacker can't stay below the threshold);
- the worker never learns which of its verdicts are checked; the correlator compares the verifier's verdicts with
  the alerts the workers claimed, raises `detector_disagreement` and recovers the suppressed alert.

`verification.py`; experiments E7 and E11. A verifier's flag is evidence like any other: it feeds the fixed point,
so chains a dishonest worker hid are found downstream as well (the verifier takes part in the watermark, because a late
verdict can still start a chain).

Two limits are measured, not assumed away. A liar that hides only what carries no risk marker is caught at the audit
rate, not on sight (E11). And the verifier can run a different detector from the workers (`verify["detector"]`), in
which case a disagreement no longer proves the worker lied, only that one of the two is wrong.

## 5b. Detectors, and what they need from the design

`detectors.py` puts every content check behind one interface: `pattern` (the scanner's rules), `classifier` (a trained
model, run from ONNX), `llm` (a local language model through Ollama) and `cascade` (the classifier on everything, the
model only on what it flags). Two things were learned by measuring them on other people's data, and both are now in
the code:

- Trained models lose an attack buried in long text, so long responses are scored in short overlapping windows.
- They also fire on structure: at short windows the classifier flagged most raw JSON outputs. `prose_of` gives them
  only the sentences in a response.

A detector that varies between calls would break replay, so `verdicts.py` records the first answer per event, first
writer wins on the broker. The equivalence then holds for each log (`THEOREM.md`).

## 5c. Seeing memory

A gateway can't see most memory traffic: on Trojan Hippo Bench's real transcripts, recall is silent on every backend,
and most backends have no memory tool at all. `memory_telemetry.py` is a thin wrapper for a store's client that reports
each store and recall as an ordinary event. No new rules are needed, because the store is just another resource.

## 5d. Broker failure, tamper evidence and minimization

- **Broker restart:** clients retry through an outage, and a worker that sees the broker's run id change goes back to its
  checkpoint and replays. What a restart can still lose depends on `appendfsync` (`benchmarks/broker_failure.py`). A
  single Redis remains a single point of failure while it is down.
- **Tamper evidence:** `integrity.py` seals each audit line in a forward-secure hash chain at the collector, so a stolen
  key can't rewrite what was already sealed. Anchors bound how much of the tail can be cut.
- **Minimization:** facts carry no tool arguments or responses. With `Plan.pseudonym_key`, resources and destinations are
  keyed hashes, since rules only ever compare them for equality. `tests/test_integrity_and_minimization.py` plants strings
  to show exactly what each design ships.

## 6. Live mode

`docker compose` runs Redis, the engine API (port 8400), one correlator, N workers and the **gateway audit
collector** (`engine/start-engine.sh`, `--scale engine-worker=N`).

- **Gateway audit collector** (`collector.py`): the ToolHive gateway runs with `--audit-config`
  (`proxy/audit-config.json`: request and response data on), writing one JSON line per tool call — `type:
  mcp_tool_call`, the policy `outcome` (`success` / `denied`), client, tool, arguments, response (format verified on
  ToolHive v0.49.0). The collector tails those logs from the gateway's state volume (read-only) into the partition
  streams, saving byte offsets only after delivery (at-least-once; the audit id becomes the event id, so a re-sent
  call produces the same alert ids). Sessions are keyed by the W3C `traceparent` trace id when the client sends one
  (the MCP 2026-07-28 model), otherwise by client + server with a new session after 300 s idle. Blocked calls raise
  `policy_denied_call`. This is TRACE's continuous telemetry: every tool call through the gateway, not only the ones
  TRACE's own scenarios make.
- The API also replays synthetic traffic at a chosen rate (its timeline scaled to wall-clock pace, so its watermarks
  don't run ahead of real events) and accepts events on `POST /ingest` — the detection service publishes each scenario
  there with its stated intent, which is what lets the engine compute IADS for real sessions.
- `GET /live/alerts?format=ocsf` exports alerts as OCSF 1.9 Detection Findings (class 2004, ATLAS techniques in
  `attacks`); `ocsf.event_to_ocsf` maps tool calls to API Activity 6003 with the AI Operation profile. Mapping only —
  not yet validated with `ocsf-validator`.
- The backend groups engine alerts from real traffic into **Incidents** (triage status, reopen on new evidence).
- The dashboard's **Correlation Engine** tab shows partition ownership live, lets an admin crash a worker, and plots
  the latest benchmark run. Privileged endpoints require the shared control token (constant-time compare, fail
  closed).

## 7. Concept map

| Concept | In TRACE | Evidence |
|---|---|---|
| Data decomposition | per-key partitioning of the event stream | `router.route`, `processor.enrich` |
| Partitioning & locality | stable hash, exclusive per-partition state | `partitioning.py`, `SessionState` |
| Pipeline parallelism | router ∥ workers ∥ correlator | `parallel.py` |
| Message passing | no shared memory; queues / Redis Streams | `parallel.py`, `distributed.py` |
| Communication cost | facts vs full events; bytes/event measured | `correlator.py`, E1, E6 |
| Granularity | batch size sweep | `router.py`, E3 |
| Load balancing & skew | over-partitioning, rendezvous, Zipf skew | `partitioning.py`, E4 |
| Synchronization | start barrier (multiprocessing and Redis), watermarks | `parallel.py`, `distributed.worker_main`, `node.py` |
| Consistency | content-derived ids, idempotent sink, order-independent joins | `model.stable_id`, `node.AlertSink` |
| Fault tolerance & coordination | leases, heartbeats, fenced checkpoints, replay | `distributed.py`, E5 |
| Backpressure | bounded queues; credit-based flow control on the broker | `parallel.py`, `distributed.throttle` |
| Performance metrics | speedup, efficiency, Karp–Flatt, Amdahl ceiling, CIs, latency percentiles | `metrics.py`, `bench.py` |
| Replication | selective redundant execution of risky verdicts on an independent verifier | `verification.py`, E7 |
| Mutual exclusion / concurrency (outside the engine) | quarantine critical section; concurrent response analysis | `proxy/control.py`, `detection/response_inspection.py` |

## 8. What is and isn't new

Not new (and cited as such): key partitioning (Hirzel, DEBS 2012), keyed-state stream processing with watermarks and
barrier snapshots (Flink; Carbone et al. 2015), semi-join reduction (Bernstein & Chiu 1981), skew-aware grouping
(Nasir et al., ICDE 2015), detect-locally-ship-summaries for provenance graphs (DistDet, USENIX Security 2023),
cross-host attack stitching (SRI's TRACE, IEEE TIFS 2021 — **same name, different system**).

Also not new: the CALM theorem (Hellerstein & Alvaro, CACM 2020; Ameloot et al., JACM 2013) and forward-secure logs
(Schneier & Kelsey, 1999). Detection across sessions and agents has been published too (Magnet, CSTM-Bench, CASPIAN,
SafeFlow).

Plausibly new, stated "to our knowledge" (web/arXiv search, not exhaustive): evaluating agent-attack correlation as a
monotone fixed point so that a divided monitor provably matches an undivided one; measuring what dividing an agent
monitor loses, against filtered central and re-keyed designs; and measuring on real attack transcripts how much a
tool-call monitor depends on memory telemetry.

## 9. Known limitations

- One laptop: "distributed" demonstrates the architecture and its communication cost, not extra hardware. Workers,
  Redis and the correlator compete for the same 16 logical CPUs (4 performance + 8 efficiency cores on the i7-1270P).
  Network behavior is emulated (`benchmarks/network.py`). Scripts for a real cluster are in
  [`CLUSTER.md`](CLUSTER.md), and have only been run with all processes on one machine.
- The correlator is one process. The fixed point could be evaluated across shards with a framework that supports
  iteration, such as Differential Dataflow. That isn't built.
- Taint over-approximates: reading a tainted resource taints the whole session, whatever the agent did with the
  content. And a chain needs a detected start: only `capability_chain` works with no content detector.
- Under the MCP 2026-07-28 spec there are no protocol sessions; "session" here means one agent task — the W3C
  trace id carried in `_meta.traceparent`. Gateway traffic without it is sessionized by a 300 s idle gap, so
  back-to-back runs from one client merge into one session and their calls can pair across runs.
- Gateway audit carries no stated intent. `intent.py` can infer one from the user's request in a clean context, if the
  request is available to the collector. It doesn't see the request today, so IADS still runs only on sessions published
  with an intent or a request.
- OCSF output is a mapping, not a validated schema conformance claim.
