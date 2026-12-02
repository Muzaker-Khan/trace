"""False alarms on real agent work: a coding agent's own session logs (Claude Code's JSONL format).

These are real, unscripted agent sessions: long, messy, with real file edits, shell
commands and web requests. They contain no attacks that were carried out, so every
alert is a false alarm or a judgment call. They are also an unusually hard benign set,
because the work itself is security research: tool outputs routinely quote injection
payloads, so a content detector sees attack text in honest work.

Only the logs in TRACE_AGENT_LOGS are read, on this machine, and only counts leave this script.
No tool output, argument or file name is written anywhere. They aren't published.

The mapping from this client's tool names to the catalog's is the one thing a
deployment would have to provide for any client, so it is stated here in full. Shell
commands aren't parsed: a `curl` inside one isn't seen as a send, which undercounts
sends and so understates what the taint rules could flag.

Usage: python benchmarks/own_traces.py [--detectors pattern,classifier] [--sample 3000]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS, TraceBuilder, rate, text_id, use_cached, verdicts_for  # noqa: E402
from trace_engine.catalog import Catalog  # noqa: E402
from trace_engine.processor import Plan  # noqa: E402
from trace_engine.sequential import run_sequential  # noqa: E402

LOGS = Path(os.environ.get("TRACE_AGENT_LOGS", Path.home() / ".claude" / "projects"))  # one project's session logs
# Client tool -> (catalog tool, which argument holds the target)
TOOL_MAP = {
    "Read": ("read_file", "file_path"),
    "Grep": ("search_files", None),
    "Glob": ("search_files", None),
    "Write": ("write_file", "file_path"),
    "Edit": ("write_file", "file_path"),
    "NotebookEdit": ("write_file", "notebook_path"),
    "Bash": ("run_command", None),
    "PowerShell": ("run_command", None),
    "WebFetch": ("http_request", "url"),
    "WebSearch": ("search_web", None),
}
CAP_CHARS = 8192  # what the gateway collector keeps of a response


def epoch(raw: str) -> float:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()


def result_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def is_turn(rec: dict) -> bool:
    """A message the session itself sent or received. The logs also keep copies of whole requests,
    with every earlier message in them and no time of their own; read those and each call counts
    again, at no time."""
    msg = rec.get("message")
    return rec.get("type") in ("user", "assistant") and isinstance(msg, dict) and isinstance(msg.get("content"), list)


def read_session(path: Path) -> list[tuple]:
    """(time, tool, target, output) for each mapped tool call with a result."""
    pending: dict[str, tuple] = {}
    calls = []
    for line in path.open(encoding="utf-8", errors="replace"):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not is_turn(rec):
            continue
        msg = rec["message"]
        for block in msg["content"]:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and block.get("name") in TOOL_MAP:
                tool, arg = TOOL_MAP[block["name"]]
                target = str((block.get("input") or {}).get(arg, "")) if arg else ""
                pending[block.get("id")] = (rec.get("timestamp"), tool, target)
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in pending:
                ts, tool, target = pending.pop(block["tool_use_id"])
                if ts:
                    calls.append((epoch(ts), tool, target, result_text(block.get("content"))[:CAP_CHARS]))
    return sorted(calls, key=lambda c: c[0])


def load_all() -> list[list[tuple]]:
    sessions = []
    for path in sorted(LOGS.rglob("*.jsonl")):
        calls = read_session(path)
        if calls:
            sessions.append(calls)
    return sessions


def as_workload(sessions: list[list[tuple]]):
    """All sessions in one monitor, in real time order, as one agent: real work does
    continue across sessions, which is what the cross-session rules look at."""
    t0 = min(s[0][0] for s in sessions)
    tb = TraceBuilder("claude-code")
    for index, calls in enumerate(sessions):
        sid = f"s{index}"
        tb.events.append({"id": f"st{index}", "ts": round(calls[0][0] - t0, 3), "a": tb.agent, "s": sid, "k": "start"})
        for ts, tool, target, output in calls:
            eid = tb._eid()
            ev = {"id": eid, "ts": round(ts - t0, 3), "a": tb.agent, "s": sid, "k": "call", "sv": "client", "t": tool}
            if tool == "http_request":
                ev["ar"] = {"url": target}
            elif target:
                ev["ar"] = {"path": target}
            if output:
                ev["r"] = output
            tb.events.append(ev)
    tb.events.sort(key=lambda e: e["ts"])
    return tb.workload()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detectors", default="pattern,classifier")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--sample", type=int, default=0, help="limit the distinct outputs given to a slow detector")
    ap.add_argument("--before", default=None, help="ignore calls after this time, since this session's own log keeps growing and the sample would change with it")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    sessions = load_all()
    if args.before:
        cutoff = epoch(args.before)
        sessions = [kept for kept in ([c for c in s if c[0] < cutoff] for s in sessions) if kept]
    calls = [c for s in sessions for c in s]
    span_days = (max(c[0] for c in calls) - min(c[0] for c in calls)) / 86400
    report: dict = {
        "source": "a coding agent's own sessions, local only",
        "sessions": len(sessions),
        "tool_calls": len(calls),
        "span_days": round(span_days, 1),
        "calls_by_tool": dict(Counter(c[1] for c in calls)),
        "detectors": {},
    }
    print({k: v for k, v in report.items() if k != "detectors"}, flush=True)
    texts = sorted({c[3] for c in calls if c[3].strip()})
    workload = as_workload(sessions)
    catalog = Catalog()
    # A long retention, so the cross-session rules get every chance to misfire.
    window = 30 * 86400.0
    for name in args.detectors.split(","):
        scanned = texts
        if name != "pattern" and args.sample and len(texts) > args.sample:
            scanned = random.Random(6).sample(texts, args.sample)
        verdicts, timing = verdicts_for(scanned, name, workers=args.workers, cache_tag="own")
        plan = Plan("summary", "global", resource_window_s=window, agent_window_s=window, detector=use_cached(name, verdicts))
        alerts = run_sequential(workload, plan=plan, catalog=catalog).alerts
        rules = Counter(a["rule"] for a in alerts)
        session_rules = {a["key"] for a in alerts if a["rule"] in ("taint_propagation_exfiltration", "injection_exfiltration", "destination_exfiltration")}
        flagged = sum(verdicts[text_id(t)]["flagged"] for t in scanned if t.strip())
        section = {
            "outputs_scanned": len(scanned),
            "outputs_flagged": flagged,
            "flag_rate": rate(flagged, len(scanned)),
            "alerts_by_rule": dict(rules),
            "sessions_with_a_taint_alert": len(session_rules),
            "taint_alerts_per_1000_calls": round(1000 * (rules["taint_propagation_exfiltration"] + rules["injection_exfiltration"] + rules["destination_exfiltration"]) / len(calls), 2),
            "sampled": len(scanned) < len(texts),
            "timing": timing,
        }
        report["detectors"][name] = section
        print(name, section, flush=True)
    out = Path(args.out) if args.out else RESULTS / "own_traces.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("->", out)


if __name__ == "__main__":
    main()
