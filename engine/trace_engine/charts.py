"""Dependency-free SVG charts for benchmark results.

Plain SVG so the report can embed them and nothing new has to be installed
(TRACE pins and minimises dependencies — it is a security tool).
"""

from __future__ import annotations

import html
import math
from pathlib import Path

PALETTE = ["#2563eb", "#dc2626", "#16a34a", "#9333ea", "#ea580c", "#0891b2"]
W, H, ML, MR, MT, MB = 640, 380, 64, 170, 44, 52


def _fmt(v: float) -> str:
    if v == 0:
        return "0"
    if abs(v) >= 1000:
        return f"{v / 1000:.0f}k" if abs(v) >= 10_000 else f"{v / 1000:.1f}k"
    if abs(v) >= 10:
        return f"{v:.0f}"
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _scale(lo: float, hi: float, a: float, b: float, log: bool = False):
    if log:
        lo, hi = math.log10(lo), math.log10(hi)
    span = (hi - lo) or 1.0

    def f(v: float) -> float:
        v = math.log10(v) if log else v
        return a + (v - lo) / span * (b - a)

    return f


def _frame(title: str, xlabel: str, ylabel: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="system-ui,Segoe UI,sans-serif" font-size="12">',
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
        f'<text x="{ML}" y="24" font-size="15" font-weight="600" fill="#111827">{html.escape(title)}</text>',
        f'<text x="{ML + (W - ML - MR) / 2}" y="{H - 12}" text-anchor="middle" fill="#374151">{html.escape(xlabel)}</text>',
        f'<text transform="translate(16,{MT + (H - MT - MB) / 2}) rotate(-90)" text-anchor="middle" fill="#374151">{html.escape(ylabel)}</text>',
    ]


def line_chart(path: Path, title: str, xlabel: str, ylabel: str, series: dict[str, list[tuple[float, float]]], *, ideal: bool = False, logx: bool = False, ymin: float | None = 0.0) -> None:
    pts = [p for s in series.values() for p in s]
    if not pts:
        return
    xs = sorted({x for x, _ in pts})
    ys = [y for _, y in pts]
    xlo, xhi = min(xs), max(xs)
    ylo = ymin if ymin is not None else min(ys)
    yhi = max(ys + ([xhi] if ideal else []))
    yhi = yhi * 1.08 if yhi > 0 else 1
    sx = _scale(xlo, xhi if xhi > xlo else xlo + 1, ML, W - MR, logx)
    sy = _scale(ylo, yhi, H - MB, MT)
    out = _frame(title, xlabel, ylabel)
    for i in range(6):
        v = ylo + (yhi - ylo) * i / 5
        y = sy(v)
        out.append(f'<line x1="{ML}" y1="{y:.1f}" x2="{W - MR}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        out.append(f'<text x="{ML - 6}" y="{y + 4:.1f}" text-anchor="end" fill="#6b7280">{_fmt(v)}</text>')
    for x in xs:
        out.append(f'<text x="{sx(x):.1f}" y="{H - MB + 16}" text-anchor="middle" fill="#6b7280">{_fmt(x)}</text>')
    out.append(f'<line x1="{ML}" y1="{H - MB}" x2="{W - MR}" y2="{H - MB}" stroke="#9ca3af"/>')
    legend_y = MT + 4
    if ideal:
        out.append(f'<line x1="{sx(xlo):.1f}" y1="{sy(xlo):.1f}" x2="{sx(xhi):.1f}" y2="{sy(xhi):.1f}" stroke="#9ca3af" stroke-dasharray="5 4"/>')
        out.append(f'<line x1="{W - MR + 14}" y1="{legend_y}" x2="{W - MR + 34}" y2="{legend_y}" stroke="#9ca3af" stroke-dasharray="5 4"/><text x="{W - MR + 40}" y="{legend_y + 4}" fill="#374151">ideal (linear)</text>')
        legend_y += 18
    for i, (name, s) in enumerate(series.items()):
        color = PALETTE[i % len(PALETTE)]
        s = sorted(s)
        d = " ".join(f"{'M' if j == 0 else 'L'}{sx(x):.1f},{sy(y):.1f}" for j, (x, y) in enumerate(s))
        out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.2"/>')
        for x, y in s:
            out.append(f'<circle cx="{sx(x):.1f}" cy="{sy(y):.1f}" r="3.2" fill="{color}"><title>{html.escape(name)}: {_fmt(x)} → {y:.3g}</title></circle>')
        out.append(f'<line x1="{W - MR + 14}" y1="{legend_y}" x2="{W - MR + 34}" y2="{legend_y}" stroke="{color}" stroke-width="2.2"/><text x="{W - MR + 40}" y="{legend_y + 4}" fill="#374151">{html.escape(name)}</text>')
        legend_y += 18
    out.append("</svg>")
    path.write_text("\n".join(out), encoding="utf-8")


def bar_chart(path: Path, title: str, ylabel: str, bars: list[tuple[str, float]], *, ymax: float | None = None) -> None:
    if not bars:
        return
    hi = ymax if ymax is not None else max(v for _, v in bars) * 1.1 or 1
    sy = _scale(0, hi, H - MB, MT)
    out = _frame(title, "", ylabel)
    for i in range(6):
        v = hi * i / 5
        out.append(f'<line x1="{ML}" y1="{sy(v):.1f}" x2="{W - 24}" y2="{sy(v):.1f}" stroke="#e5e7eb"/><text x="{ML - 6}" y="{sy(v) + 4:.1f}" text-anchor="end" fill="#6b7280">{_fmt(v)}</text>')
    slot = (W - 24 - ML) / len(bars)
    for i, (label, v) in enumerate(bars):
        x = ML + i * slot + slot * 0.15
        bw = slot * 0.7
        out.append(f'<rect x="{x:.1f}" y="{sy(v):.1f}" width="{bw:.1f}" height="{H - MB - sy(v):.1f}" fill="{PALETTE[i % len(PALETTE)]}"><title>{html.escape(label)}: {v:.4g}</title></rect>')
        out.append(f'<text x="{x + bw / 2:.1f}" y="{sy(v) - 5:.1f}" text-anchor="middle" fill="#111827">{_fmt(v)}</text>')
        out.append(f'<text x="{x + bw / 2:.1f}" y="{H - MB + 16}" text-anchor="middle" fill="#374151" font-size="11">{html.escape(label)}</text>')
    out.append("</svg>")
    path.write_text("\n".join(out), encoding="utf-8")


def write_charts(doc: dict, out: Path) -> None:
    recs = doc["records"]
    for mode in ("parallel", "distributed"):
        e1 = [r for r in recs if r["experiment"] == "E1" and r["mode"] == mode]
        if not e1:
            continue
        groups: dict[str, list] = {}
        for r in e1:
            groups.setdefault(f"{r['strategy']}/{r['partition_key']}", []).append(r)
        line_chart(out / f"e1_speedup_{mode}.svg", f"E1 strong scaling — speedup ({mode})", "workers", "speedup  T1 / Tp",
                   {k: [(r["workers"], r["speedup"]) for r in v] for k, v in groups.items()}, ideal=True)
        line_chart(out / f"e1_efficiency_{mode}.svg", f"E1 parallel efficiency ({mode})", "workers", "efficiency  S / p",
                   {k: [(r["workers"], r["efficiency"]) for r in v] for k, v in groups.items()})
        line_chart(out / f"e1_throughput_{mode}.svg", f"E1 throughput ({mode})", "workers", "events / second",
                   {k: [(r["workers"], r["throughput_eps"]) for r in v] for k, v in groups.items()})
        kf = {k: [(r["workers"], r["karp_flatt"]) for r in v if r.get("karp_flatt") is not None] for k, v in groups.items()}
        line_chart(out / f"e1_karp_flatt_{mode}.svg", f"E1 Karp–Flatt serial fraction ({mode})", "workers", "e", {k: v for k, v in kf.items() if v}, ymin=None)
        wmax = max(r["workers"] for r in e1)
        top = [r for r in e1 if r["workers"] == wmax]
        bar_chart(out / f"e1_fidelity_{mode}.svg", f"Alerts found vs sequential reference (W={wmax}, {mode})", "recall vs sequential",
                  [(f"{r['strategy']}/{r['partition_key']}", r["fidelity"]["recall_vs_sequential"]) for r in top], ymax=1.05)
        bar_chart(out / f"e1_comm_{mode}.svg", f"Bytes shipped to the correlator per event (W={wmax}, {mode})", "bytes / event",
                  [(f"{r['strategy']}/{r['partition_key']}", r.get("comm", {}).get("workers_to_correlator_bytes_per_event", 0)) for r in top])

    e2 = [r for r in recs if r["experiment"] == "E2"]
    if e2:
        series = {}
        for mode in sorted({r["mode"] for r in e2}):
            rows = sorted((r for r in e2 if r["mode"] == mode), key=lambda r: r["workers"])
            t1 = next((r["elapsed_s"] for r in rows if r["workers"] == 1), None)
            if t1:
                series[mode] = [(r["workers"], t1 / r["elapsed_s"]) for r in rows]
        line_chart(out / "e2_weak_scaling.svg", "E2 weak scaling efficiency (work ∝ workers)", "workers", "T(1 worker, n) / T(p workers, p·n)", series, ymin=0.0)

    e3 = [r for r in recs if r["experiment"] == "E3"]
    if e3:
        line_chart(out / "e3_granularity_throughput.svg", "E3 batch size vs throughput", "events per batch (log)", "events / second",
                   {"summary/session": [(r["batch"], r["throughput_eps"]) for r in e3]}, logx=True)
        line_chart(out / "e3_granularity_messages.svg", "E3 batch size vs router messages", "events per batch (log)", "messages router → workers",
                   {"summary/session": [(r["batch"], r.get("comm", {}).get("router_to_workers_msgs", 0)) for r in e3]}, logx=True)

    e4 = [r for r in recs if r["experiment"] == "E4"]
    if e4:
        line_chart(out / "e4_skew_speedup.svg", "E4 key skew vs speedup (summary strategy)", "Zipf exponent s", "speedup",
                   {f"partition by {k}": [(r["zipf_s"], r["speedup"]) for r in e4 if r["partition_key"] == k] for k in ("session", "agent")})
        line_chart(out / "e4_skew_imbalance.svg", "E4 key skew vs load imbalance", "Zipf exponent s", "max / mean events per worker",
                   {f"partition by {k}": [(r["zipf_s"], r["imbalance"].get("events_max_over_mean", 1)) for r in e4 if r["partition_key"] == k] for k in ("session", "agent")}, ymin=None)

    e5 = [r for r in recs if r["experiment"] == "E5" and (r.get("extra") or {}).get("recovery")]
    if e5:
        bar_chart(out / "e5_replay.svg", "E5 entries replayed after a worker kill", "replayed stream entries",
                  [(f"ckpt every {r['extra']['ckpt_every']}", r["extra"]["recovery"]["replayed_entries"]) for r in e5])
        bar_chart(out / "e5_recovery.svg", "E5 recovery time after a worker kill", "seconds",
                  [(f"ckpt every {r['extra']['ckpt_every']}", r["extra"]["recovery"]["recovery_s"] or 0) for r in e5])

    e7 = [r for r in recs if r["experiment"] == "E7" and (r.get("extra") or {}).get("verify")]
    if e7:
        label = lambda r: f"{r['extra']['verify']['policy']}{'' if r['extra']['verify'].get('liar') is not None else ' (honest)'}"
        bar_chart(out / "e7_overhead.svg", "E7 share of content events verified twice", "% of content events", [(label(r), r["extra"]["verify"].get("overhead_pct", 0)) for r in e7])
        bar_chart(out / "e7_recall.svg", "E7 injection alerts kept despite a lying worker", "recall vs sequential", [(label(r), r.get("injection_recall", 0)) for r in e7], ymax=1.05)

    e6 = [r for r in recs if r["experiment"] == "E6"]
    if e6:
        line_chart(out / "e6_ratio_speedup.svg", "E6 per-event work vs speedup", "response bytes per content event", "speedup",
                   {s: [(r["response_bytes"], r["speedup"]) for r in e6 if r["strategy"] == s] for s in ("summary", "central")})
