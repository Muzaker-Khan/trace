# When a divided monitor gives the same answer as an undivided one

This states the guarantee behind fact exchange, the assumptions it needs, and how each part was checked. Code: `engine/trace_engine/correlator.py`. Tests: `engine/tests/test_properties.py`, `mutation_check.py`.

## The model

An **event** has a unique id, an event time, an agent, a session and a tool call with its response. A **session** belongs to one agent.

A monitor produces alerts in three steps:

1. **Verdicts.** A function `v(e)` of one event: did a detector flag its content?
2. **Session evidence.** A function of one session's events in order. It produces single-session alerts (`response_injection`, sequence rules, intent divergence), and facts: `injected`, `read`, `write`, `cred`, `send`. A read is reported with the session's next write, credential read or send.
3. **The rule program Π** over those facts, in the correlator.

**The rule class.** Π is a set of Datalog rules over facts, with time comparisons and no negation or aggregation. Recursion is allowed. In each rule, the alert's identity is a function of the head's arguments only, never of the proof.

The program in use:

```
tainted(S, t)     :- injected(S, t).
tainted(S, t)     :- read(S, R, t), tainted_res(R, t0), t0 < t <= t0 + W_res.
tainted_res(R, t) :- write(S, R, t), tainted(S, t0), t0 < t.

injection_exfiltration(send)         :- send(S, t), injected(S, t0), t0 < t.
taint_propagation_exfiltration(send) :- send(S, t), read(S, R, t1), tainted_res(R, t0), t0 < t1 < t.
cross_session_exfiltration(c, send)  :- cred(S1, A, c), tainted(S1, t0), t0 < c, send(S2, A, t), S1 != S2, c < t <= c + W_agent.
capability_chain(c, send)            :- cred(S1, A, c), send(S2, A, t), S1 != S2, c < t <= c + W_cap.
destination_exfiltration(send)       :- send(S, D, t), named(D, t0), t0 < t <= t0 + W_res.
```

`named(D, t)` says that content flagged at time t mentions the outside destination D.

**The carry rule** (`Plan.carry_words`, off by default) is a choice of how a write inherits taint. A write whose text the monitor can see no longer follows its session. It passes taint on only if it repeats content from an output that was itself flagged or tainted:

```
tainted_res(R, t) :- open_write(S, R, t), tainted(S, t0), t0 < t.
tainted_res(R, t) :- text_write(S, R, t), carries(S, R, t, e), injected(S, e, t_e).
tainted_res(R, t) :- text_write(S, R, t), carries(S, R, t, e), read(S, R', t_e, e),
                     tainted_res(R', t0), t0 < t_e <= t0 + W_res.
```

`open_write` is a write whose text isn't visible, so it is treated as carrying everything. `carries(S, R, t, e)` says the text shares a run of `carry_words` words, or an outside destination, with output `e`, which came earlier in the session. A worker works it out from one session's text, so it is session evidence like any other fact and is reported with the write. `open_write` and `text_write` are two positive facts, not a test for absence, so all three rules stay in the class. The rest of the argument below applies unchanged, and the property tests check it with their own brute-force evaluation (`carry_oracle`).

Why it exists: without it, taint feeds itself. A tainted session stores a note, the next session recalls it and becomes tainted, and its note is tainted too, each one restarting the retention window. On honest work, one false flag taints nearly everything (`benchmarks/memory_benign.py`).

A rule like "alert if a send has *no* taint" is outside the class, and so is "alert on the *third* failed login". Both can change their answer as more facts arrive.

## Assumptions

| # | Assumption | In this system |
|---|---|---|
| A1 | **Session order.** A session's events reach their partition in event-time order, and a partition's output stays in order | One agent emits a session's events in sequence; queues and streams are FIFO per partition |
| A2 | **Reliable delivery.** Every fact and watermark is delivered at least once | Broker streams, replay from checkpoints after a crash |
| A3 | **Stable verdicts.** An event gets one verdict | The pattern detector is deterministic. For detectors that vary, a verdict log records the first answer, atomically, so replays and takeovers get the same one (`verdicts.py`) |
| A4 | **Positive rules.** Π has no negation or aggregation | By inspection of the rules above |
| A5 | **Head-determined ids.** An alert's id depends only on the rule and the head's arguments | `stable_id(rule, [send])`, or `[cred, send]` |
| A6 | **Honest watermarks.** After a partition sends watermark w, it sends no fact whose event happened before w | The router computes `max event time - disorder limit` and sends it in-band |
| A7 | **Bounded session gaps.** No session goes quiet for longer than the idle limit and then continues | 1 hour. Workers and correlator use the same constant |

The division can be anything that keeps each session in one partition at a time: by session, by agent, with any number of partitions and workers. Moving a partition between workers after a crash is covered by A2, since the new owner restores a checkpoint and replays.

## The claim

**Under A1 to A7, for any partition count, any division key that keeps sessions whole, and any interleaving of the partitions' outputs at the correlator, the divided monitor raises exactly the alert set of the undivided monitor. Duplicated messages change nothing.**

**With a detector that varies,** the claim holds for each verdict log: given a log, the divided monitor raises exactly what the undivided monitor raises from that log. Two logs are two different detections. How far they differ measures the detector's instability, and has nothing to do with the division. (`tests/test_designs_and_detectors.py` checks this with a detector that flips half its answers.)

**More evidence can only add alerts.** A verifier's later verdict is one more `injected` fact, so a detector's flag can be added at any time, and the fixed point just grows. It can't be retracted, which means a false flag stays, and that a correction must be handled outside the rules.

## Why it holds

**Step 1: the same evidence.** By A3, each event gets the same verdict wherever it runs. By A1, each session is processed in the same order wherever it runs, so single-session alerts and facts are the same set. Duplicates from A2 don't matter, because facts and alerts are identified by content.

**Step 2: without eviction, the same conclusions.** The correlator evaluates Π incrementally: each new fact is joined against everything known, and new conclusions are carried forward until nothing changes. Π is monotone by A4, so facts only ever add conclusions. A monotone program reaches the same least fixed point under any order and batching of its inputs. This is the sufficient direction of the CALM theorem (Hellerstein and Alvaro; Ameloot et al.). By A5, the alert set is a function of that fixed point, even though the proof recorded in an alert's detail can vary with arrival order.

**Step 3: eviction loses nothing.** Every rule's premises are ordered in time, and every cause is strictly earlier than its effect. A watermark w, by A6, means every fact about an event before w has been delivered. Checking each table:

| Dropped when w passes | Why nothing can still need it |
|---|---|
| A waiting read, at its own time `t` | It can only inherit from a write before `t`, which has been delivered. A later write can't taint it |
| A session's write, credential or send, at `t` | Its taint status depends only on causes before `t`, which have been delivered, so its status is final. That includes a write's carried outputs, which all came earlier in its session |
| An agent's send, at `t` | It joins only with credentials before `t`, already delivered |
| A send to a destination, at `t` | It joins only with namings before `t`, already delivered |
| A named destination, at `t + W_res` | Any send it could join has a time of at most `t + W_res` |
| An agent's credential, at `t + W_cap` | Any send it could join has a time of at most `t + W_cap` |
| A tainted credential, at `t + W_agent` | The same, with its own window |
| A tainted resource, at `t + W_res + idle` | A read within the window can arrive up to `idle` late, reported with its session's next sink (A7) |
| A tainted session, at last activity `+ idle` | By A7, it has no further events |

So every derivation in the full fixed point is still available when its last premise arrives, and step 2 applies. ∎

This is a proof sketch, not a machine-checked proof. Its weakest link is the step from the code to the rules: whether `correlator.py` really implements Π. That is what the tests below are for.

## How it was checked

**Against an independent definition.** `oracle()` in `test_properties.py` evaluates Π by brute force, recomputing to a fixed point, sharing no code with the correlator. Property tests compare it with the undivided monitor, the divided monitor (1 to 32 partitions, both keys, random interleavings, duplicated messages), and the correlator fed facts in a fully random order.

**The tests can fail.** `mutation_check.py` plants bugs one at a time and counts how often the checks expose each. Every planted bug is caught, including one that restores the original design's blind spot. Without this step, three bugs went undetected at first, because streams rarely formed multi-hop chains; the streams were then biased toward chains and overlapping timing.

**Assumptions matter.** `AssumptionsAreNecessary` breaks them one at a time and shows the guarantee failing: an event later than the disorder limit, a lost fact, a detector that changes its mind, a rule with negation, an id that names the proof.

**The class has a sharp edge in practice.** A re-keyed second stage (`rekey.py`) is complete for rules that join once, and loses every chain of two or more hops. It needs one more stage per hop or a feedback loop, which is what evaluating the rules to a fixed point provides.

## What this does not say

- It says the divided monitor is as good as the undivided one, not that either is good. Detection accuracy is a separate question.
- A6 is a real limit. A collector that delivers an event later than the disorder limit can lose an alert silently.
- A negated or counting rule needs a different treatment, such as waiting for a watermark before deciding. Intent divergence is safe because it is computed within one session, in order.
- Taint here over-approximates: reading a tainted resource taints the whole session, whatever the agent did with the content. With the carry rule off, this also passes into everything the session writes. That is a limit on precision and has no effect on completeness of the division.
- The carry rule trades recall for precision, and the guarantee doesn't cover that trade. A note in entirely new words, with no address in common with the flagged text, carries nothing, so its taint is lost. "Exactly the alerts of the undivided monitor" stays true, of a monitor that now misses that note (`benchmarks/own_words.py` measures how often).
- The guarantee covers what is visible. A recall that no telemetry reports is no fact at all, so no rule can use it: on Trojan Hippo Bench's real traces, a monitor with only tool calls connects almost none of the attacks (`benchmarks/trojan_hippo.py`).
- The correlator stays one process. The rules could be evaluated across shards with a framework that supports iteration, such as Differential Dataflow. That hasn't been built here.
