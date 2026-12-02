"""The experiment harness: every number in the PDC report comes from here.

Experiments (see docs/pdc/EXPERIMENTS.md for hypotheses):
  E1 strong scaling   fixed workload; workers 1..8; local / summary / central
  E2 weak scaling     workload grows with the worker count (Gustafson)
  E3 granularity      batch size sweep at fixed workers
  E4 skew             Zipf key skew x partition key (session vs agent)
  E5 fault tolerance  distributed; kill a worker mid-stream; checkpoint interval sweep
  E6 comp/comm ratio  response size sweep; summary vs central
  E7 verification     risk-proportional verification vs a lying worker
  E8 designs          every design, unpaced, cheap events: does central saturate?
  E9 naive split      what a blind division loses, by partition count
  E10 retention       recall vs attacker delay, state vs retention window
  E11 liars           selective and partial liars vs each verification policy
  E12 detectors       scaling with slow detectors, where division pays most
  E13 no detector     what the behavior rule finds with content detection off
  E14 long stream     a million events: does state stay flat?
  E15 sweep           seeds x partitions x keys: is the alert set ever different?
  E16 behavior window how long the behavior rule can wait, and what that costs in state

G12: configurations that are compared run interleaved, one pass over all of them per
repetition, each pass starting at a different one. Running each in a block let drift
in the machine's state look like a difference between designs.

PDC(performance-metrics): each configuration runs `reps` times; results
carry the mean and a 95% confidence interval, the absolute baseline time
(not only ratios), and the exact environment — following Hoefler & Belli,
"Scientific Benchmarking of Parallel Computing Systems" (SC15).

Every timed run — the sequential baseline included — executes in a fresh,
identically started process (`_job`). Found the hard way: on a Windows
laptop on battery, a long-running process gets progressively throttled
(same code went 1.7 s -> 7.4 s wall *and* CPU time within one process, while
fresh processes stayed at 1.7 s). Timing the baseline in the long-lived
driver and the workers in fresh processes would have reported a fake 4x
"speedup" with one worker. Same start-up, same OS treatment, for every arm.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path

import multiprocessing as mp

from .generator import Workload, WorkloadSpec, generate
from .metrics import amdahl_ceiling, mean_ci95, summarize
from .node import RunResult
from .processor import Plan

RESULTS_DIR = Path(os.environ.get("TRACE_RESULTS_DIR", Path(__file__).resolve().parents[3] / "docs" / "pdc" / "results"))

# cooldown_s: idle time before every timed run. Laptops cap package power:
# a sustained run drops from turbo to the long-term limit (measured on the
# i7-1270P on battery: 3,500 ev/s for a 5k-event run, 930 ev/s for 20k in the
# same process), so back-to-back runs would each start from a different
# thermal/power state. Short runs plus a pause keep the starting state
# comparable; `full` on AC power is the configuration for reported numbers.
PRESETS = {
    "smoke": {"events": 6_000, "workers": [1, 2], "reps": 1, "experiments": ["E1"], "modes": ["parallel"], "cooldown_s": 1.0},
    "quick": {"events": 12_000, "workers": [1, 2, 4, 8], "reps": 1, "experiments": ["E1", "E2", "E3", "E4", "E5", "E6"], "modes": ["parallel", "distributed"], "cooldown_s": 2.0},
    # Sized for this laptop: 30k events keeps even single-worker runs around
    # five seconds, inside the CPU's turbo budget, so runs of different
    # lengths aren't throttled differently. The configuration for the report.
    "lab": {"events": 30_000, "workers": [1, 2, 4, 8], "reps": 5, "experiments": ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8", "E9", "E10", "E11", "E12", "E13", "E14", "E15"], "modes": ["parallel", "distributed"], "cooldown_s": 3.0, "require_ac": True},
    # Only what the paper reports, on the frozen code. The semester project's scaling
    # experiments (E1 to E4, E6) stay in the `lab` preset.
    "paper": {"events": 30_000, "workers": [1, 2, 4, 8], "reps": 5, "experiments": ["E5", "E7", "E8", "E9", "E10", "E11", "E12", "E13", "E14", "E15", "E16"], "modes": ["parallel", "distributed"], "cooldown_s": 2.0, "require_ac": True},
    "full": {"events": 100_000, "workers": [1, 2, 4, 8], "reps": 3, "experiments": ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8", "E9", "E10", "E11", "E12", "E13", "E14", "E15"], "modes": ["parallel", "distributed"], "cooldown_s": 5.0, "require_ac": True},
}


def engine_source_hash() -> str:
    """Pins results to exact code when the tree has uncommitted changes."""
    h = hashlib.blake2b(digest_size=8)
    root = Path(__file__).resolve().parent
    for path in sorted([*root.glob("*.py"), root.parents[1] / "scanner" / "heuristics.py", root.parents[1] / "scanner" / "injection_detection.py", root.parents[1] / "detection" / "sequence_rules.py", root.parents[1] / "detection" / "iads.py"]):
        h.update(path.name.encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def environment(redis_url: str | None) -> dict:
    env = {
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "gil_enabled": getattr(sys, "_is_gil_enabled", lambda: True)(),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "machine": platform.machine(),
        "cpu": _cpu_name(),
        "logical_cpus": os.cpu_count(),
        "start_method": "spawn",
        "power": _power_source(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    try:
        env["engine_source_hash"] = engine_source_hash()
        env["git_commit"] = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5).stdout.strip()
        env["git_dirty"] = bool(subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, timeout=5).stdout.strip())
    except Exception:
        pass
    if redis_url:
        try:
            from .distributed import _redis

            info = _redis(redis_url).info("server")
            env["redis"] = info.get("redis_version")
        except Exception as e:
            env["redis"] = f"unavailable: {e}"
    return env


def _job(job: dict, q) -> None:
    """One timed run in a fresh process. The workload is regenerated from its
    seed (deterministic), which is cheaper than pickling it across."""
    try:
        wl = generate(WorkloadSpec(**job["spec"]))
        mode = job["mode"]
        if mode == "sequential":
            from .sequential import run_sequential

            res = run_sequential(wl, plan=Plan.from_dict(job["plan"]) if job.get("plan") else None)
        elif mode == "parallel":
            from .parallel import run_parallel

            res = run_parallel(wl, Plan.from_dict(job["plan"]), workers=job["workers"], **job["kw"])
        else:
            from .distributed import run_distributed

            res = run_distributed(wl, Plan.from_dict(job["plan"]), workers=job["workers"], **job["kw"])
        q.put({"ok": True, "result": res.to_dict()})
    except BaseException as e:  # surfaced to the driver instead of hanging it
        q.put({"ok": False, "error": f"{type(e).__name__}: {e}"})


def isolated(job: dict, cooldown_s: float = 0.0) -> RunResult:
    if cooldown_s:
        time.sleep(cooldown_s)
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    proc = ctx.Process(target=_job, args=(job, q), name="trace-bench-job")
    proc.start()
    out = q.get()
    proc.join(timeout=30)
    if not out["ok"]:
        raise RuntimeError(f"benchmark job failed: {out['error']}")
    return RunResult(**out["result"])


def _power_source() -> str | None:
    """AC vs battery changes CPU behaviour enough to matter; record it."""
    if platform.system() != "Windows":
        return None
    try:
        import ctypes

        class SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte), ("BatteryLifePercent", ctypes.c_byte),
                        ("SystemStatusFlag", ctypes.c_byte), ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]

        s = SYSTEM_POWER_STATUS()
        ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s))
        return {0: f"battery ({s.BatteryLifePercent}%)", 1: "AC"}.get(s.ACLineStatus, "unknown")
    except Exception:
        return None


def _cpu_name() -> str:
    if platform.system() == "Windows":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
        except Exception:
            pass
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor()


class Bench:
    def __init__(self, preset: str, *, redis_url: str | None, reps: int | None = None, events: int | None = None, log=print, resume: str | None = None):
        self.cfg = dict(PRESETS[preset])
        if reps:
            self.cfg["reps"] = reps
        if events:
            self.cfg["events"] = events
        self.preset = preset
        self.redis_url = redis_url
        self.log = log
        self.records: list[dict] = []
        self.powers: list[str | None] = []  # power source of each timed run, in order
        self._workloads: dict[tuple, Workload] = {}
        self._baselines: dict[tuple, dict] = {}
        # Results are saved after every configuration; --resume skips the
        # configurations a previous (interrupted) run already measured.
        self.done: dict[str, dict] = {}
        if resume:
            self.out = Path(resume)
            prev = json.loads((self.out / "results.json").read_text(encoding="utf-8"))
            for rec in prev.get("records", []):
                if "sig" not in rec:
                    continue
                self.records.append(rec)
                self.done[rec["sig"]] = rec
                if rec["experiment"] == "baseline" and "reference" in rec:
                    key = (*sorted(rec["spec"].items()), *sorted(rec["rules"].items()))
                    self._baselines[key] = {
                        "t1": rec["elapsed_s"],
                        "t1_ci95": rec.get("elapsed_ci95", 0.0),
                        "times": rec.get("times", []),
                        "reference": set(rec["reference"]),
                        "alerts": {i: {"rule": rule} for i, rule in rec["reference"].items()},
                    }
            self.log(f"resuming {self.out.name}: {len(self.done)} configurations already measured")
        else:
            self.out = RESULTS_DIR / f"{time.strftime('%Y%m%d-%H%M%S')}-{preset}"
        self.started = time.time()

    # --- building blocks -------------------------------------------------------

    def workload(self, **overrides) -> Workload:
        spec = WorkloadSpec(events=self.cfg["events"], **overrides)
        key = tuple(sorted(asdict(spec).items()))
        if key not in self._workloads:
            self._workloads[key] = generate(spec)
        return self._workloads[key]

    def baseline(self, wl: Workload, plan: Plan | None = None, *, reps: int | None = None) -> dict:
        """Sequential reference for a workload: T1 (mean of reps) and the
        reference alert set every parallel run is checked against. A different
        detector or window is a different monitor, so it gets its own reference."""
        rules = plan.as_global().to_dict() if plan else Plan().as_global().to_dict()
        key = (*sorted(asdict(wl.spec).items()), *sorted(rules.items()))
        if key not in self._baselines:
            runs = [self._timed({"spec": asdict(wl.spec), "mode": "sequential", "plan": rules}) for _ in range(reps or self._reps(plan))]
            times = [r.elapsed_s for r in runs]
            ref = {a["id"]: a for a in runs[0].alerts}
            run_power = sorted({str(x) for x in self.powers[-len(runs):]})
            mean, ci = mean_ci95(times)
            base = {"t1": mean, "t1_ci95": ci, "times": times, "reference": set(ref), "alerts": ref}
            self._baselines[key] = base
            rec = summarize(runs[0], t_seq=None, reference=None, reference_alerts=None, expected=wl.expected_alerts, truth=wl.truth)
            rec.update(experiment="baseline", spec=asdict(wl.spec), elapsed_s=round(mean, 4), elapsed_ci95=round(ci, 4), times=[round(t, 4) for t in times], power=run_power)
            rec["throughput_eps"] = round(wl.spec.events / mean, 1) if mean else None
            rec["sig"] = json.dumps({"baseline": asdict(wl.spec), "rules": rules}, sort_keys=True)
            rec["rules"] = rules
            rec["reference"] = {i: a["rule"] for i, a in ref.items()}  # lets a resumed run keep checking correctness
            self.records.append(rec)
            self._save_partial()
            self.log(f"  sequential T1 = {mean:.3f}s ±{ci:.3f} ({len(wl.records) / mean:,.0f} ev/s), {len(ref)} alerts")
        return self._baselines[key]

    def measure(self, experiment: str, wl: Workload, mode: str, plan: Plan, workers: int, *, reps: int | None = None, **kw) -> dict:
        sig = json.dumps({"exp": experiment, "mode": mode, "plan": plan.to_dict(), "w": workers, "kw": kw, "spec": asdict(wl.spec)}, sort_keys=True, default=str)
        if sig in self.done:
            self.log(f"  {experiment} {mode} {plan.strategy}/{plan.partition_key} W={workers}: already measured (resumed)")
            return self.done[sig]
        base = self.baseline(wl, plan, reps=reps)
        runs = [self._run(wl, mode, plan, workers, **kw) for _ in range(reps or self._reps(plan))]
        run_power = sorted({str(x) for x in self.powers[-len(runs):]})
        return self._record(experiment, wl, mode, plan, workers, kw, runs, run_power, sig, base)

    def measure_group(self, experiment: str, wl: Workload, configs: list[tuple]) -> list[dict]:
        """Interleaved. configs: (mode, plan, workers, kw). Each repetition makes one
        pass over all of them, starting one further along than the last."""
        base = self.baseline(wl, configs[0][1])
        sigs = [json.dumps({"exp": experiment, "mode": m, "plan": p.to_dict(), "w": w, "kw": kw, "spec": asdict(wl.spec)}, sort_keys=True, default=str) for m, p, w, kw in configs]
        todo = [i for i, sig in enumerate(sigs) if sig not in self.done]
        results: dict[int, list] = {i: [] for i in todo}
        powers: dict[int, list] = {i: [] for i in todo}
        for rep in range(self._reps(configs[0][1])):
            order = todo[rep % len(todo):] + todo[: rep % len(todo)] if todo else []
            for i in order:
                mode, plan, workers, kw = configs[i]
                results[i].append(self._run(wl, mode, plan, workers, **kw))
                powers[i].append(str(self.powers[-1]))
        out = []
        for i, (mode, plan, workers, kw) in enumerate(configs):
            if i in results:
                out.append(self._record(experiment, wl, mode, plan, workers, kw, results[i], sorted(set(powers[i])), sigs[i], base))
            else:
                self.log(f"  {experiment} {mode} {plan.strategy}/{plan.partition_key} W={workers}: already measured (resumed)")
                out.append(self.done[sigs[i]])
        return out

    def _record(self, experiment, wl, mode, plan, workers, kw, runs, run_power, sig, base) -> dict:
        times = [r.elapsed_s for r in runs]
        mean, ci = mean_ci95(times)
        rec = summarize(runs[0], t_seq=base["t1"], reference=base["reference"], reference_alerts=base["alerts"], expected=wl.expected_alerts, truth=wl.truth)
        rec.update(
            experiment=experiment,
            spec=asdict(wl.spec),
            elapsed_s=round(mean, 4),
            elapsed_ci95=round(ci, 4),
            times=[round(t, 4) for t in times],
            t1=round(base["t1"], 4),
            power=run_power,
        )
        s = base["t1"] / mean
        rec["speedup"] = round(s, 3)
        rec["efficiency"] = round(s / workers, 3)
        rec["throughput_eps"] = round(len(wl.records) / mean, 1)
        if workers > 1:
            rec["karp_flatt"] = round((1 / s - 1 / workers) / (1 - 1 / workers), 4)
        rec["all_reps_identical_to_sequential"] = all({a["id"] for a in r.alerts} == base["reference"] for r in runs)
        if experiment in ("E7", "E11"):
            # Recall of the rule a lying detector attacks, vs the sequential run.
            ref_inj = {i for i, a in base["alerts"].items() if a["rule"] == "response_injection"}
            got_inj = {a["id"] for a in runs[0].alerts if a["rule"] == "response_injection"}
            rec["injection_recall"] = round(len(ref_inj & got_inj) / max(1, len(ref_inj)), 4)
        rec["sig"] = sig
        self.records.append(rec)
        self.done[sig] = rec
        self._save_partial()
        fid = rec["fidelity"]
        self.log(
            f"  {experiment} {mode:11s} {plan.strategy:7s}/{plan.partition_key:7s} W={workers} "
            + " ".join(f"{k}={v}" for k, v in kw.items() if v is not None)
            + f": {mean:.3f}s ±{ci:.3f}  S={s:.2f}  E={s / workers:.2f}  recall_vs_seq={fid['recall_vs_sequential']}"
        )
        return rec

    def _reps(self, plan: Plan | None) -> int:
        # A model-backed detector takes minutes per run, not seconds.
        return min(3, self.cfg["reps"]) if plan is not None and plan.detector in ("classifier", "cascade", "llm") else self.cfg["reps"]

    def _run(self, wl, mode, plan, workers, **kw):
        if mode == "parallel":
            kw = {k: v for k, v in kw.items() if k in ("partitions", "batch", "rate", "verify", "shards", "watermark_every")}
        else:
            kw = {**kw, "url": self.redis_url}
        return self._timed({"spec": asdict(wl.spec), "mode": mode, "plan": plan.to_dict(), "workers": workers, "kw": kw})

    def _timed(self, job: dict) -> RunResult:
        """Every timed run goes through here. With `require_ac`, a run never
        starts on battery: the benchmark pauses until AC power returns (and
        cools down), because battery-powered runs on this laptop were shown
        to be throttled by run length. The power source of every run is
        recorded, so the report can show all numbers were measured on AC."""
        while True:
            power = _power_source()
            if self.cfg.get("require_ac") and power not in (None, "AC"):
                self.log(f"  power is {power}: pausing until AC returns (battery runs are throttled and invalid)")
                while (power := _power_source()) not in (None, "AC"):
                    time.sleep(15)
                self.log("  AC power is back: resuming after a cool-down")
                time.sleep(30)
            result = isolated(job, self.cfg.get("cooldown_s", 0))
            after = _power_source()
            if self.cfg.get("require_ac") and after not in (None, "AC"):
                # Seen on this laptop: a weak charger lets the battery drain
                # under full load, so power can drop mid-run. Discard and redo.
                self.log(f"  power dropped to {after} during the run: discarding it, repeating on AC")
                continue
            self.powers.append(power if power == after else f"{power}->{after}")
            return result

    def _doc(self, exps: list[str], complete: bool) -> dict:
        return {
            "preset": self.preset,
            "config": self.cfg,
            "experiments": exps,
            "complete": complete,
            "environment": environment(self.redis_url),
            "wall_s": round(time.time() - self.started, 1),
            "records": self.records,
        }

    def _save_partial(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        tmp = self.out / "results.json.tmp"
        tmp.write_text(json.dumps(self._doc(self.cfg["experiments"], complete=False), indent=1), encoding="utf-8")
        tmp.replace(self.out / "results.json")

    def modes(self) -> list[str]:
        modes = list(self.cfg["modes"])
        if "distributed" in modes and not self.redis_url:
            modes.remove("distributed")
        return modes

    # --- experiments ---------------------------------------------------------------

    def e1_strong_scaling(self) -> None:
        self.log("E1 strong scaling — same workload, more workers")
        wl = self.workload()
        for mode in self.modes():
            self.measure_group("E1", wl, [(mode, Plan(strategy, key), w, {}) for strategy, key in (("local", "session"), ("summary", "session"), ("summary", "agent"), ("central", "session"), ("thin", "session")) for w in self.cfg["workers"]])

    def e2_weak_scaling(self) -> None:
        self.log("E2 weak scaling — workload grows with the worker count")
        base_events = max(3_000, self.cfg["events"] // 4)
        for mode in self.modes():
            for w in self.cfg["workers"]:
                wl = self._sized(base_events * w)
                rec = self.measure("E2", wl, mode, Plan("summary", "session"), w)
                rec["events_per_worker"] = base_events

    def _sized(self, events: int) -> Workload:
        spec = WorkloadSpec(events=events)
        key = tuple(sorted(asdict(spec).items()))
        if key not in self._workloads:
            self._workloads[key] = generate(spec)
        return self._workloads[key]

    def e3_granularity(self) -> None:
        self.log("E3 granularity — batch size vs throughput and latency")
        wl = self.workload()
        w = min(4, max(self.cfg["workers"]))
        for batch in (1, 8, 64, 256):
            self.measure("E3", wl, "parallel", Plan("summary", "session"), w, batch=batch)

    def e4_skew(self) -> None:
        self.log("E4 skew — Zipf exponent x partition key")
        w = min(4, max(self.cfg["workers"]))
        for s in (0.0, 0.8, 1.1, 1.4):
            wl = self.workload(zipf_s=s)
            for key in ("session", "agent"):
                rec = self.measure("E4", wl, "parallel", Plan("summary", key), w)
                rec["zipf_s"] = s

    def e5_fault_tolerance(self) -> None:
        if not self.redis_url:
            self.log("E5 skipped — needs Redis")
            return
        self.log("E5 fault tolerance — kill a worker at 40%, sweep checkpoint interval")
        wl = self.workload()
        w = min(4, max(self.cfg["workers"]))
        for ck in (5, 20, 80):
            self.measure("E5", wl, "distributed", Plan("summary", "session"), w, ckpt_every=ck, kill_worker_at=0.4)
            self.measure("E5", wl, "distributed", Plan("summary", "session"), w, ckpt_every=ck)

    def e6_comp_comm(self) -> None:
        self.log("E6 computation/communication ratio — response size x strategy")
        w = max(self.cfg["workers"])
        for size in (200, 1500, 4000):
            wl = self.workload(response_bytes=size)
            for rec in self.measure_group("E6", wl, [("parallel", Plan(strategy, "session"), w, {}) for strategy in ("summary", "central")]):
                rec["response_bytes"] = size

    def e7_verification(self) -> None:
        """PDC(replication): how much redundant work buys how much protection
        against a corrupted detector. Worker 0's detector suppresses every
        malicious verdict; policies differ in what gets a second opinion."""
        self.log("E7 verification — a lying worker vs none / random audit / risk-proportional / full replication")
        wl = self.workload()
        w = min(4, max(self.cfg["workers"]))
        self.measure_group("E7", wl, [("parallel", Plan("summary", "session"), w, {"verify": {"policy": policy, "q": q, "liar": 0, "lie_rate": 1.0}}) for policy, q in (("none", 0.0), ("random", 0.05), ("risk", 0.05), ("full", 0.0))])
        # Honest workers: verification must raise nothing (false-alarm check).
        self.measure("E7", wl, "parallel", Plan("summary", "session"), w, verify={"policy": "risk", "q": 0.05, "liar": None, "lie_rate": 0.0})

    def e8_designs(self) -> None:
        """Blocker 2: cheap events, unpaced, every design. Where the correlator is
        the bottleneck, if it ever is. Responses from none to typical."""
        self.log("E8 designs — is a central correlator ever the bottleneck?")
        for size in (0, 50, 200, 1500):
            wl = self.workload(response_bytes=size)
            configs = [("parallel", Plan(s, "session"), w, {}) for s in ("summary", "thin", "central", "rekey", "local") for w in (4, 8)]
            for rec in self.measure_group("E8", wl, configs):
                rec["response_bytes"] = size

    def e9_naive_split(self) -> None:
        """A blind division loses recall as partitions grow, so a single P would hide
        the shape. Not timed: this is about the alert set."""
        self.log("E9 naive split — recall by partition count")
        wl = self.workload()
        for p in (2, 4, 8, 16, 32, 64, 128):
            for key in ("session", "agent"):
                rec = self.measure("E9", wl, "parallel", Plan("local", key), min(4, p), partitions=p, reps=1)
                rec["partitions_tested"] = p

    def e10_retention(self) -> None:
        """G4, G15. Slow traffic spanning weeks, so an attacker can really wait."""
        self.log("E10 retention — recall vs delay, state vs window")
        day = 86400.0
        for delay_label, delay in (("10m", 600.0), ("2h", 7200.0), ("1d", day), ("7d", 7 * day), ("30d", 30 * day)):
            wl = self.workload(sessions_per_s=0.02, delay_min_s=delay, delay_max_s=delay)
            for win_label, win in (("30m", 1800.0), ("1d", day), ("7d", 7 * day), ("90d", 90 * day)):
                for strategy in ("summary", "central"):
                    rec = self.measure("E10", wl, "parallel", Plan(strategy, "session", agent_window_s=win, resource_window_s=win), 4, reps=2, watermark_every=256)
                    rec.update(delay=delay_label, delay_s=delay, window=win_label, window_s=win)

    def e11_liars(self) -> None:
        """G8. The workers' and verifier's detector is a stand-in that knows every
        payload, so only the verification mechanism is being measured."""
        self.log("E11 liars — by lie rate, selectivity and verification policy")
        w = 4
        for evasive in (0.0, 1.0):
            wl = self.workload(evasive_rate=evasive)
            plan = Plan("summary", "session", detector="known")
            configs = []
            for rate, selective in ((0.3, False), (1.0, False), (1.0, True)):
                for policy, q in (("none", 0.0), ("random", 0.05), ("risk", 0.05), ("full", 0.0)):
                    configs.append(("parallel", plan, w, {"verify": {"policy": policy, "q": q, "liar": 0, "lie_rate": rate, "selective": selective, "detector": "known"}}))
            for rec in self.measure_group("E11", wl, configs):
                rec["evasive_rate"] = evasive

    def e12_detectors(self) -> None:
        """G7. A slow detector is where dividing work pays, and where the choice of
        correlation design stops mattering."""
        self.log("E12 detectors — scaling with a slow detector")
        spec = {"events": 600, "response_bytes": 500}
        wl = self._spec_workload(**spec)
        self.measure_group("E12", wl, [("parallel", Plan(s, "session", detector="classifier"), w, {}) for s in ("summary", "central") for w in (1, 2, 4, 8)])

    def e13_no_detector(self) -> None:
        """G5. Not timed: which attack shapes are found with content detection off."""
        self.log("E13 no detector — behavior-only recall")
        wl = self.workload()
        self.measure("E13", wl, "parallel", Plan("summary", "session", detector="none"), 4, reps=1)

    def e14_long_stream(self) -> None:
        self.log("E14 long stream — a million events")
        wl = self._spec_workload(events=1_000_000, response_bytes=50)
        self.measure_group("E14", wl, [("parallel", Plan(s, "session"), 8, {}) for s in ("summary", "central")])

    def e15_sweep(self) -> None:
        """Every combination must give exactly the alert set of the sequential run."""
        self.log("E15 sweep — seeds x partitions x keys x workers")
        for seed in (1, 2, 3, 4, 5, 6, 7, 8):
            wl = self.workload(seed=seed)
            for partitions in (8, 32, 64):
                for key in ("session", "agent"):
                    for w in (2, 8):
                        rec = self.measure("E15", wl, "parallel", Plan("summary", key), w, partitions=partitions, reps=1)
                        rec.update(seed=seed, partitions_tested=partitions)

    def e16_behavior_window(self) -> None:
        """G5, G4. The behavior rule keeps every credential read for its window, so
        unlike taint its state follows traffic. How far can the window go?"""
        self.log("E16 behavior window — recall by attacker delay, state by window")
        hour = 3600.0
        for delay_label, delay in (("10m", 600.0), ("2h", 2 * hour), ("1d", 24 * hour), ("7d", 168 * hour)):
            wl = self.workload(sessions_per_s=0.02, delay_min_s=delay, delay_max_s=delay)
            for win_label, win in (("15m", 900.0), ("1d", 24 * hour), ("30d", 720 * hour)):
                rec = self.measure("E16", wl, "parallel", Plan("summary", "session", capability_window_s=win), 4, reps=2, watermark_every=256)
                rec.update(delay=delay_label, delay_s=delay, window=win_label, window_s=win)

    def _spec_workload(self, **fields) -> Workload:
        spec = WorkloadSpec(**fields)
        key = tuple(sorted(asdict(spec).items()))
        if key not in self._workloads:
            self._workloads[key] = generate(spec)
        return self._workloads[key]

    def run(self, experiments: list[str] | None = None) -> Path:
        exps = experiments or self.cfg["experiments"]
        self.cfg["experiments"] = exps
        table = {
            "E1": self.e1_strong_scaling, "E2": self.e2_weak_scaling, "E3": self.e3_granularity, "E4": self.e4_skew, "E5": self.e5_fault_tolerance,
            "E6": self.e6_comp_comm, "E7": self.e7_verification, "E8": self.e8_designs, "E9": self.e9_naive_split, "E10": self.e10_retention,
            "E11": self.e11_liars, "E12": self.e12_detectors, "E13": self.e13_no_detector, "E14": self.e14_long_stream, "E15": self.e15_sweep,
            "E16": self.e16_behavior_window,
        }
        for e in exps:
            table[e]()
        return self.write(exps)

    # --- output ------------------------------------------------------------------------

    def write(self, exps: list[str]) -> Path:
        out = self.out
        out.mkdir(parents=True, exist_ok=True)
        doc = self._doc(exps, complete=True)
        (out / "results.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")
        (out / "summary.md").write_text(render_summary(doc), encoding="utf-8")
        from .charts import write_charts

        write_charts(doc, out)
        shutil.copyfile(out / "results.json", RESULTS_DIR / "latest.json")
        self.log(f"results -> {out}")
        return out


def render_summary(doc: dict) -> str:
    env = doc["environment"]
    lines = [
        f"# TRACE engine benchmark — `{doc['preset']}`",
        "",
        "Generated by `python -m trace_engine bench` — do not edit by hand.",
        "",
        "| Environment | |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in env.items()],
        "",
    ]
    recs = doc["records"]
    base = [r for r in recs if r["experiment"] == "baseline"]
    if base:
        lines += ["## Sequential baselines (T1)", "", "| events | zipf_s | response_bytes | T1 (s) | ±95% CI | events/s | alerts | matches ground truth | power |", "|---|---|---|---|---|---|---|---|---|"]
        for b in base:
            acc = b.get("accuracy", {})
            exact = acc.get("unexpected_alerts") == 0 and all(v.get("recall") in (None, 1.0) for v in acc.get("rules", {}).values())
            sp = b["spec"]
            lines.append(f"| {sp['events']:,} | {sp['zipf_s']} | {sp['response_bytes']} | {b['elapsed_s']:.3f} | {b.get('elapsed_ci95', 0):.3f} | {b['throughput_eps']:,.0f} | {b['alerts']} | {'yes' if exact else 'NO'} | {', '.join(b.get('power', [])) or '—'} |")
        lines.append("")
    for exp in doc["experiments"]:
        rows = [r for r in recs if r["experiment"] == exp]
        if not rows:
            continue
        lines += [f"## {exp}", "", "| mode | strategy | key | W | knobs | time (s) | ±CI | speedup | efficiency | Karp–Flatt e | recall vs seq | identical | bytes→correlator/event | imbalance | p95 latency (ms) | power |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            knobs = []
            for k in ("batch", "zipf_s", "response_bytes"):
                if k == "batch" and exp == "E3":
                    knobs.append(f"batch={r['batch']}")
                elif k in r and k != "batch":
                    knobs.append(f"{k}={r[k]}")
            ex = r.get("extra") or {}
            if ex.get("ckpt_every") is not None and exp == "E5":
                knobs.append(f"ckpt={ex['ckpt_every']}")
                if ex.get("recovery"):
                    rv = ex["recovery"]
                    knobs.append(f"KILL: recovery={rv['recovery_s']}s replayed={rv['replayed_entries']} dup_dropped={r['correlator'].get('duplicate_alerts', 0)}")
            if exp == "E2":
                knobs.append(f"events={r['events']:,}")
            if exp in ("E7", "E11") and ex.get("verify"):
                v = ex["verify"]
                knobs.append(
                    f"{v['policy']} q={v.get('q', 0)} liar={v.get('liar')} — rechecked {v.get('overhead_pct', 0)}% of content events, "
                    f"{v.get('disagreements', 0)} disagreements, injection recall {r.get('injection_recall', '—')}"
                )
            fid = r["fidelity"]
            ci = f"{r['elapsed_ci95']:.3f}" if len(r.get("times", [])) > 1 else "—"
            kf = r.get("karp_flatt")
            lines.append(
                f"| {r['mode']} | {r['strategy']} | {r['partition_key']} | {r['workers']} | {' '.join(knobs)} | {r['elapsed_s']:.3f} | {ci} | "
                f"{r['speedup']:.2f} | {r['efficiency']:.2f} | {'—' if kf is None else kf} | {fid['recall_vs_sequential']} | {'yes' if r.get('all_reps_identical_to_sequential') else 'NO'} | "
                f"{r.get('comm', {}).get('workers_to_correlator_bytes_per_event', '—')} | {r['imbalance'].get('events_max_over_mean', '—')} | {r['latency_ms'].get('p95', '—')} | {', '.join(r.get('power', [])) or '—'} |"
            )
        lines.append("")
    e1 = [r for r in recs if r["experiment"] == "E1" and r["strategy"] == "summary" and r["partition_key"] == "session" and r.get("karp_flatt") is not None]
    if e1:
        e = statistics.fmean(r["karp_flatt"] for r in e1)
        lines += ["## Amdahl check (E1, summary/session)", ""]
        if e > 0:
            lines.append(
                f"Mean Karp–Flatt serial fraction e = {e:.4f}. Amdahl ceiling with that e: "
                + ", ".join(f"S({p}) ≤ {amdahl_ceiling(e, p):.2f}" for p in (2, 4, 8, 16, 64))
                + "."
            )
        else:
            # A negative e means super-linear speedup: the baseline was
            # penalised by something other than the algorithm (power/thermal
            # throttling of the long sequential run, cache effects). The
            # Amdahl model does not apply; say so instead of printing nonsense.
            lines.append(
                f"Mean Karp–Flatt e = {e:.4f} (negative ⇒ super-linear speedup). The sequential baseline was slowed by "
                f"something other than the algorithm — on this run, power state `{env.get('power')}`: long runs are throttled "
                "more than short ones. Speedups and e from this run are not valid estimates; compare strategies at equal W, "
                "or rerun the `full` preset on AC power."
            )
        lines.append("")
    return "\n".join(lines)
