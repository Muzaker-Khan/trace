"""Turning raw runs into the numbers a PDC report needs.

PDC(performance-metrics): definitions used throughout —
  speedup      S(p) = T1 / Tp            T1 = the sequential reference run
  efficiency   E(p) = S(p) / p
  Karp-Flatt   e(p) = (1/S - 1/p) / (1 - 1/p)
               the experimentally determined serial fraction (Karp & Flatt,
               CACM 1990). If e stays flat as p grows, the limit is genuinely
               serial work (Amdahl); if it grows, the limit is overhead that
               scales with p — communication, contention, imbalance.
  Amdahl       S(p) <= 1 / (e + (1 - e)/p)  — the ceiling a measured e implies
  scaled speedup (Gustafson) in weak scaling: p * T1(n) / Tp(p*n)
p is the number of partition workers. The router and the correlator are
extra processes in every parallel run; they are the serial stages e measures.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter


def peak_rss_bytes() -> int | None:
    """This process's peak resident memory. Only what the OS says, so it includes the
    interpreter and everything imported; compare between runs, not with a state count."""
    try:
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    except ImportError:
        pass
    try:
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return int(pmc.PeakWorkingSetSize)
    except Exception:
        return None
    return None


def percentile(sorted_vals: list[float], q: float) -> float | None:
    if not sorted_vals:
        return None
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(q / 100 * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def karp_flatt(speedup: float, p: int) -> float | None:
    if p <= 1 or speedup <= 0:
        return None
    return (1 / speedup - 1 / p) / (1 - 1 / p)


def amdahl_ceiling(serial_fraction: float, p: int) -> float:
    return 1 / (serial_fraction + (1 - serial_fraction) / p)


def mean_ci95(values: list[float]) -> tuple[float, float]:
    """Mean and half-width of a 95% confidence interval (t-distribution for
    small samples). Hoefler & Belli (SC15): report variability, not just a
    single number."""
    if not values:
        return (math.nan, math.nan)
    m = statistics.fmean(values)
    if len(values) < 2:
        return (m, 0.0)
    t = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}.get(len(values), 1.96)
    return (m, t * statistics.stdev(values) / math.sqrt(len(values)))


def fidelity(alert_ids: set[str], reference: set[str], alerts_by_id: dict) -> dict:
    """How the run's alert set compares with the sequential reference. A
    correct parallelisation scores recall 1.0 and extra 0."""
    missing = reference - alert_ids
    extra = alert_ids - reference
    return {
        "recall_vs_sequential": round(len(reference & alert_ids) / len(reference), 4) if reference else 1.0,
        "missing": len(missing),
        "extra": len(extra),
        "identical": not missing and not extra,
        "missing_by_rule": dict(Counter(alerts_by_id[i]["rule"] for i in missing if i in alerts_by_id)),
    }


def accuracy(alert_ids: set[str], alerts: list[dict], expected: dict[str, dict]) -> dict:
    """Against the generator's ground truth: per-rule precision/recall and
    per-attack-type recall of each attack's primary rule."""
    by_rule_alerts = Counter(a["rule"] for a in alerts)
    by_rule_expected = Counter(v["rule"] for v in expected.values())
    tp_by_rule = Counter(expected[i]["rule"] for i in alert_ids if i in expected)
    rules = {}
    for rule in sorted(set(by_rule_alerts) | set(by_rule_expected)):
        tp = tp_by_rule.get(rule, 0)
        rules[rule] = {
            "expected": by_rule_expected.get(rule, 0),
            "raised": by_rule_alerts.get(rule, 0),
            "recall": round(tp / by_rule_expected[rule], 4) if by_rule_expected.get(rule) else None,
            "precision": round(tp / by_rule_alerts[rule], 4) if by_rule_alerts.get(rule) else None,
        }
    return {"rules": rules, "unexpected_alerts": len(alert_ids - set(expected))}


def attack_recall(alert_ids: set[str], truth: list[dict]) -> dict:
    from .model import stable_id

    per_type: dict[str, list[int]] = {}
    for atk in truth:
        primary = next(e for e in atk["expect"] if e["rule"] == atk["primary"])
        hit = stable_id(primary["rule"], primary["eids"]) in alert_ids
        per_type.setdefault(atk["type"], []).append(int(hit))
    return {t: {"attacks": len(v), "detected": sum(v), "recall": round(sum(v) / len(v), 4)} for t, v in sorted(per_type.items())}


def latency_ms(alerts: list[dict]) -> dict:
    lat = sorted((a["sk"] - a["i"]) * 1000 for a in alerts if a.get("i") and a.get("sk"))
    if not lat:
        return {}
    return {
        "n": len(lat),
        "p50": round(percentile(lat, 50), 2),
        "p95": round(percentile(lat, 95), 2),
        "p99": round(percentile(lat, 99), 2),
        "max": round(lat[-1], 2),
    }


def imbalance(worker_stats: list[dict]) -> dict:
    """PDC(skew): max/mean of per-worker load. 1.0 is perfect balance; the
    slowest worker finishes last, so a value of 1.5 caps speedup at p/1.5."""
    events = [s.get("events", 0) for s in worker_stats]
    busy = [s.get("busy_s", 0.0) for s in worker_stats]
    out = {}
    if events and statistics.fmean(events) > 0:
        out["events_max_over_mean"] = round(max(events) / statistics.fmean(events), 3)
    if busy and statistics.fmean(busy) > 0:
        out["busy_max_over_mean"] = round(max(busy) / statistics.fmean(busy), 3)
    return out


def summarize(run, *, t_seq: float | None, reference: set[str] | None, reference_alerts: dict | None, expected: dict | None, truth: list | None) -> dict:
    """One flat record per run — what results.json and the charts read."""
    ids = {a["id"] for a in run.alerts}
    rec = {
        "mode": run.mode,
        "strategy": run.strategy,
        "partition_key": run.partition_key,
        "workers": run.workers,
        "partitions": run.partitions,
        "batch": run.batch,
        "events": run.events,
        "elapsed_s": round(run.elapsed_s, 4),
        "throughput_eps": round(run.events / run.elapsed_s, 1) if run.elapsed_s else None,
        "alerts": len(ids),
    }
    if t_seq:
        s = t_seq / run.elapsed_s
        rec["speedup"] = round(s, 3)
        rec["efficiency"] = round(s / run.workers, 3)
        kf = karp_flatt(s, run.workers)
        rec["karp_flatt"] = round(kf, 4) if kf is not None else None
    if reference is not None:
        rec["fidelity"] = fidelity(ids, reference, reference_alerts or {})
    if expected is not None:
        rec["accuracy"] = accuracy(ids, run.alerts, expected)
    if truth is not None:
        rec["attack_recall"] = attack_recall(ids, truth)
    rec["latency_ms"] = latency_ms(run.alerts)
    rec["imbalance"] = imbalance(run.worker_stats)
    if run.comm:
        rec["comm"] = dict(run.comm)
        rec["comm"]["workers_to_correlator_bytes_per_event"] = round(run.comm.get("workers_to_correlator_bytes", 0) / max(1, run.events), 2)
    rec["correlator"] = run.correlator
    if run.extra:
        rec["extra"] = run.extra
    rec["worker_stats"] = run.worker_stats
    return rec
