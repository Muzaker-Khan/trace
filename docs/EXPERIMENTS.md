# Research question, hypotheses and experiments

## Research question

> For multi-event correlation over MCP agent tool-call telemetry, how do the partition key (session vs agent)
> and the cross-partition strategy (local-only, central correlator, partition-aware fact exchange) trade
> throughput and scalability against detection completeness and communication cost — and can partition-aware
> fact exchange keep the alert set identical to sequential execution, including after worker failures, while
> scaling close to the naive partitioned version?

## Hypotheses

| # | Hypothesis | Tested by | Pass condition |
|---|---|---|---|
| H1 | Partition-aware fact exchange (`summary`) raises **exactly** the sequential alert set, for every worker count and both partition keys | E1, unit tests | `identical = yes` in every row |
| H2 | Naive partitioning (`local`) loses cross-partition chains; for a 2-session chain under random hashing over P partitions, recall ≈ 1/P (agent key keeps cross-session chains but not cross-agent ones) | E1 fidelity, `test_local_strategy_loses_only_uncovered_rules` | measured recall of the cross-session rule ≈ 1/32 with session key; 1.0 with agent key |
| H3 | `summary` scales close to `local` (small Karp–Flatt serial fraction), while `central` pays for shipping every event through one correlator | E1, E6 | summary speedup within ~10 % of local; central's e rises as per-event work shrinks (E6) |
| H4 | `summary` ships far fewer bytes to the correlator than `central` | E1 comm | bytes/event an order of magnitude lower |
| H5 | Agent partitioning ships fewer facts but suffers load imbalance under Zipf key skew; session partitioning stays balanced | E4 | imbalance (max/mean) grows with s for agent key only |
| H6 | With leases, fenced checkpoints, replay and an idempotent sink, killing a worker mid-stream loses and duplicates nothing; recovery time ≈ lease TTL; replay length grows with the checkpoint interval | E5, `test_worker_crash_loses_and_duplicates_nothing` | identical alert set; replayed entries increase with `ckpt_every` (until the interval exceeds a partition's stream length — see RESULTS.md) |
| H7 | Risk-proportional verification (router-scored risk + random audit floor, independent verifier) catches a worker whose detector suppresses malicious verdicts and recovers the suppressed alerts, at a small fraction of full replication's extra work, with no false alarms on honest workers | E7, `test_verification_catches_a_lying_worker` | disagreements > 0 with a liar, 0 when honest; injection recall back to 1.0; re-checked share ≪ 100 % |

## Baselines and arms

| Arm | Description |
|---|---|
| B0 sequential | one process, one partition, every rule local — T1 and the correctness oracle |
| B1 local | partitioned, no cross-partition exchange (what "just run it in parallel" gives you) |
| B2 central | partitioned per-event analysis, all events to one stateful correlator (the typical SIEM shape) |
| **P summary/session** | partition-aware placement, facts for agent- and resource-keyed rules |
| **P summary/agent** | same, agent partitioning (agent-keyed rules become local) |
| B3 thin | central with a forwarding filter: events stripped to the fields rules read |
| B4 rekey | second stage of shards keyed by agent and resource, one join per stage |

Each runs in **parallel** mode (processes + queues on one machine) and **distributed** mode (processes that share
only a Redis broker).

## Metrics (definitions in `trace_engine/metrics.py`)

- Speedup `S = T1/Tp`, efficiency `E = S/p`, Karp–Flatt `e = (1/S − 1/p)/(1 − 1/p)`, Amdahl ceiling `1/(e + (1−e)/p)`.
- Throughput (events/s), mean ± 95 % CI over repetitions (t-distribution), absolute T1 always reported.
- **Fidelity**: recall vs the sequential alert set, missing/extra counts, missing broken down by rule.
- **Accuracy** vs injected ground truth (per rule; per attack type for the primary rule).
- Communication: bytes and messages router → workers and workers → correlator; bytes per event.
- Load imbalance: max/mean events and busy time per worker.
- Latency: ingest → sink, p50/p95/p99 (meaningful in paced runs; unpaced runs measure saturation).
- Fault tolerance: recovery time (kill → last partition re-owned), replayed stream entries, duplicates dropped.

## Experiments (`python -m trace_engine bench --preset quick|lab|full [--experiments E1,E5] [--resume <dir>]`)

| | Varies | Fixed | Figures |
|---|---|---|---|
| E1 strong scaling | workers 1, 2, 4, 8 × arm × mode | workload | `e1_speedup_*`, `e1_efficiency_*`, `e1_karp_flatt_*`, `e1_fidelity_*`, `e1_comm_*` |
| E2 weak scaling | workers, with events ∝ workers | per-worker load | `e2_weak_scaling` |
| E3 granularity | batch 1, 8, 64, 256 | W=4, summary/session | `e3_granularity_*` |
| E4 skew | Zipf s 0, 0.8, 1.1, 1.4 × partition key | W=4, summary | `e4_skew_*` |
| E5 fault tolerance | checkpoint interval 5, 20, 80; with/without a kill at 40 % | W=4, distributed | `e5_replay`, `e5_recovery` |
| E6 computation/communication | response size 200, 1500, 4000 B × summary/central | W=max | `e6_ratio_speedup` |
| E7 verification | none / random audit (q=0.05) / risk-proportional (floor 0.05) / full replication, worker 0 lying; + honest control | W=4, summary/session | `e7_overhead`, `e7_recall` |
| E8 designs | response size 0, 50, 200, 1500 B x local / summary / thin / central / rekey x W=4, 8 | unpaced, interleaved | throughput, correlator busy share, traffic, recall by attack shape |
| E9 naive split | partitions 2 to 128 x key | local, W=4 or fewer | recall against the 1/P prediction |
| E10 retention | attacker delay 10 min to 30 days x window 30 min to 90 days x summary/central | slow traffic spanning weeks | recall by shape, peak state, peak memory |
| E11 liars | lie rate 0.3, 1.0 x selective x verification policy x evasive payloads | detector that knows every payload, so only verification is measured | recovery of hidden alerts and of the chains built on them |
| E12 detectors | W=1, 2, 4, 8 x summary/central | trained classifier, 600 events | scaling with a slow detector |
| E13 no detector | - | detector off | which shapes the behavior rule finds alone |
| E14 long stream | summary/central | 1,000,000 events, W=8 | throughput, peak state |
| E15 sweep | 8 seeds x 8, 32, 64 partitions x key x W=2, 8 | summary | is the alert set ever different? |

Outside the matrix, in `engine/benchmarks/`, with published results in [trace-artifact](https://github.com/Muzaker-Khan/trace-artifact):

| Script | Question |
|---|---|
| `trojan_hippo.py` | On real attack transcripts from GPT-5 and Gemini, what does a gateway monitor see, with and without memory telemetry, by detector and backend? Recall against wait and retention |
| `agentdojo.py` | Given a compromised agent, is it noticed before the harm? False alarms on benign tasks; divergence with stated and inferred intent |
| `atbench.py` | Recall by risk source and false alarms on 1,000 labeled trajectories, plus the older release as a hold-out |
| `cstm.py` | What a per-session check scores on a benchmark with no tool calls |
| `text_detectors.py` | Each detector on labeled text, bare and buried in filler |
| `own_traces.py` | False alarms on this project's own real agent sessions, counts only |
| `memory_store.py` | The official MCP memory server: scripted attacks with controls, wrapper overhead, a live local-model agent |
| `llm_replay.py` | How much a language model's verdicts vary, and what that does to alerts |
| `broker_failure.py` | A broker killed mid-run, by durability setting |
| `network.py` | The designs through an emulated network: delay and bandwidth |
| `response_time.py` | Time to block and collateral damage on the real gateway |
| `integrity_cost.py` | Cost per event of the hash chain, and how reliably tampering is found |

## Method (Hoefler & Belli, SC15)

- Every timed run — **including the sequential baseline** — executes in a fresh, identically started process.
  This was found necessary, not assumed: on the development laptop running on battery, a long-lived process was
  progressively throttled (identical code: 1.7 s in a fresh process, 7.4 s wall *and* CPU after a few runs in the
  same process), which would have shown a fake ~4× "speedup" with a single worker.
- Workers are started with `spawn` on every OS and synchronised on a barrier before the clock starts, so process
  start-up is not counted as work.
- The workload is regenerated from its seed in each run (deterministic), so every arm processes identical events.
- Correctness is checked before speed is reported: every run's alert ids are compared with the sequential run's.
- The `lab` and `full` presets refuse to time a run on battery: they pause until AC power returns, then cool down;
  a run during which power dropped is discarded and repeated; every result row records the power source it was
  measured on (`power` column in `summary.md`); results are saved after every configuration and `--resume`
  continues an interrupted run.
- Each results file records Python patch version, GIL state, OS build, CPU model, logical CPUs, power source
  (AC/battery), Redis version and git commit.

## Threats to validity

- **Single machine, hybrid CPU.** The i7-1270P has 4 performance + 8 efficiency cores (16 threads); the OS decides
  placement, so efficiency beyond ~4 workers mixes algorithmic and hardware effects. Router, correlator and Redis
  share those cores. Measured, not assumed: the lab run's single-worker summary/central runs were 57–75 % slower
  than single-worker local, and that gap fell to 0.5–2.5 % with every process pinned to the performance cores
  (`results/20261102-ac-checks`). Read speedups from W = 2 up. Pinning removes this noise, but W > 4 can't be pinned
  to full performance cores on this CPU. Check that pinning took effect: an earlier script did not, and its result
  had to be retracted.
- **Some baselines are unexpectedly slow.** The 60k-event sequential baseline ran at 3,639 ev/s against 6,210 at 30k,
  yet the 100k baseline in an earlier partial run reached 5,647, so it is not a simple trend with length (cause not
  isolated). Speedups against a slow baseline are inflated, so weak scaling is reported as T(1)/T(W).
- **Arms run in a fixed order.** All repetitions of one arm run before the next, so slow drift (power, heat) is
  confounded with the arm. This produced a false result once: the partial 100k run's last arm (central) looked 2.8×
  slower than summary; alternating the two on AC found a much smaller gap (RESULTS.md, H3). Per-run AC checks remove
  the power case; a claim that one arm is slower than another should still be confirmed with the arms interleaved,
  and with nothing else running on the machine.
- **Power state.** Benchmarks on battery are throttled and noisier; run the `lab` or `full` preset on AC power,
  with the Windows power mode on "Best performance", for numbers that go in the report.
- **Synthetic workload.** Attack shapes and benign traffic are generated; the generator is designed so the
  sequential run's alerts equal the injected ground truth exactly (checked in every run), which makes it a sound
  test of *execution* fidelity, not of detection accuracy on real traffic.
- **Fixed-trace super-linearity** (Weaver & Sommer): strong-scaling efficiency above 1.0 at small W on a fixed
  workload is usually cache/scheduling noise; E2 (weak scaling) is the check.

## Results

The latest run's tables are in `results/<run>/summary.md` (generated — do not edit), with SVG figures
alongside and `results/latest.json` for the dashboard.
