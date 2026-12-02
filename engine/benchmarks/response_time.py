"""Time to block, and what blocking costs everyone else, on the real gateway.

Runs against the actual stack: ToolHive enforcing Cedar policy in front of the demo MCP
server, with TRACE's control API (proxy/control.py) adding the forbid rule.
Two probes call tools through the gateway the whole time, one on the tool being
quarantined and one on an unrelated tool, each opening its own MCP session per call.

  time_to_block   from the quarantine request until the tool is first refused
  calls_let_through  successful calls of that tool after the request was made
  outage          how long the unrelated tool was unavailable: today a policy change
                  means restarting the workload, so everything on it goes down
  sessions        whether an MCP session opened before the change still works after

The control API returns only once the gateway serves again, so `api_seconds` is the
whole response as an automated caller sees it. Rollback is measured the same way.

Requires ./proxy/start-demo.sh to have been run. The control token is read from its
gitignored file and never printed.

Usage: python benchmarks/response_time.py [--rounds 10]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from common import RESULTS  # noqa: E402

GATEWAY = "http://127.0.0.1:9800/mcp"
CONTROL = "http://127.0.0.1:8300"
TOKEN_FILE = Path(__file__).resolve().parents[2] / "proxy" / ".control-token"
TARGET_TOOL = "send_email"
TARGET_ARGS = {"to": "x@example.net", "subject": "probe", "body": "probe"}
OTHER_TOOL = "get_current_time"
PROBE_EVERY_S = 0.05


def post(url: str, body: dict, headers: dict | None = None, timeout: float = 5.0) -> tuple[int, dict, str]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


def open_session() -> str | None:
    status, headers, _ = post(GATEWAY, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "trace-response-bench", "version": "1"}}})
    if status != 200:
        raise RuntimeError(f"initialize: {status}")
    sid = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
    extra = {"Mcp-Session-Id": sid} if sid else {}
    post(GATEWAY, {"jsonrpc": "2.0", "method": "notifications/initialized"}, extra)
    return sid


def call_tool(tool: str, args: dict, sid: str | None, timeout: float = 3.0) -> str:
    """ok | denied | down"""
    headers = {"Mcp-Session-Id": sid} if sid else {}
    try:
        status, _, body = post(GATEWAY, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}}, headers, timeout)
    except Exception:
        return "down"
    if status == 200 and '"error"' not in body[:400]:
        return "ok"
    if status == 403 or "forbidden" in body.lower() or "denied" in body.lower() or "not authorized" in body.lower() or "unauthorized" in body.lower():
        return "denied"
    return "down"


class Probe(threading.Thread):
    def __init__(self, tool: str, args: dict):
        super().__init__(daemon=True)
        self.tool, self.args = tool, args
        self.samples: list[tuple[float, str]] = []
        self.stopping = False

    def run(self) -> None:
        while not self.stopping:
            t = time.time()
            try:
                sid = open_session()
                state = call_tool(self.tool, self.args, sid)
            except Exception:
                state = "down"
            self.samples.append((t, state))
            time.sleep(PROBE_EVERY_S)


def control(path: str, body: dict, token: str) -> tuple[float, dict]:
    t = time.perf_counter()
    status, _, text = post(f"{CONTROL}{path}", body, {"Authorization": f"Bearer {token}"}, timeout=120)
    if status != 200:
        raise RuntimeError(f"{path}: HTTP {status}")
    return time.perf_counter() - t, json.loads(text)


def outage_after(samples: list, t0: float) -> tuple[float, int]:
    """Longest stretch after t0 with no good answer, measured between good answers."""
    last_good = None
    worst = 0.0
    bad = 0
    for t, state in samples:
        if t < t0:
            if state == "ok":
                last_good = t
            continue
        if state == "ok":
            if last_good is not None:
                worst = max(worst, t - last_good)
            last_good = t
        else:
            bad += 1
    return worst, bad


def one_round(token: str) -> dict:
    target, other = Probe(TARGET_TOOL, TARGET_ARGS), Probe(OTHER_TOOL, {})
    target.start()
    other.start()
    time.sleep(1.5)
    old_session = open_session()
    before = call_tool(OTHER_TOOL, {}, old_session)

    t0 = time.time()
    api_q, answer = control("/quarantine", {"tool_names": [TARGET_TOOL]}, token)
    time.sleep(1.0)
    after_old_session = call_tool(OTHER_TOOL, {}, old_session)
    target.stopping = other.stopping = True
    target.join(5)
    other.join(5)

    first_denied = next((t for t, s in target.samples if t >= t0 and s == "denied"), None)
    through = sum(1 for t, s in target.samples if t >= t0 and s == "ok" and (first_denied is None or t < first_denied))
    late = sum(1 for t, s in target.samples if first_denied is not None and t > first_denied and s == "ok")
    outage, other_failures = outage_after(other.samples, t0)

    target, other = Probe(TARGET_TOOL, TARGET_ARGS), Probe(OTHER_TOOL, {})
    target.start()
    other.start()
    time.sleep(1.0)
    t1 = time.time()
    api_r, _ = control("/release", {"tool_names": [TARGET_TOOL]}, token)
    time.sleep(1.0)
    target.stopping = other.stopping = True
    target.join(5)
    other.join(5)
    first_ok = next((t for t, s in target.samples if t >= t1 and s == "ok"), None)
    release_outage, _ = outage_after(other.samples, t1)
    return {
        "restarted": answer.get("restarted"),
        "api_seconds": round(api_q, 3),
        "time_to_block_s": round(first_denied - t0, 3) if first_denied else None,
        "calls_let_through": through,
        "calls_ok_after_block": late,
        "other_tool_outage_s": round(outage, 3),
        "other_tool_failed_probes": other_failures,
        "session_opened_before": before,
        "session_opened_before_after_change": after_old_session,
        "release_api_seconds": round(api_r, 3),
        "time_to_restore_s": round(first_ok - t1, 3) if first_ok else None,
        "release_other_tool_outage_s": round(release_outage, 3),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    token = TOKEN_FILE.read_text(encoding="utf-8").strip()
    open_session()
    rows = []
    for i in range(args.rounds):
        row = one_round(token)
        rows.append(row)
        print(i, row, flush=True)
        time.sleep(2)

    def stats(key: str) -> dict:
        vals = [r[key] for r in rows if r[key] is not None]
        return {"mean": round(statistics.fmean(vals), 3), "min": min(vals), "max": max(vals), "n": len(vals)} if vals else {}

    report = {
        "gateway": "ToolHive 0.49.0, Cedar policy, restart to apply",
        "rounds": rows,
        "time_to_block_s": stats("time_to_block_s"),
        "api_seconds": stats("api_seconds"),
        "calls_let_through": stats("calls_let_through"),
        "calls_ok_after_block": stats("calls_ok_after_block"),
        "other_tool_outage_s": stats("other_tool_outage_s"),
        "time_to_restore_s": stats("time_to_restore_s"),
        "release_other_tool_outage_s": stats("release_other_tool_outage_s"),
        "sessions_surviving_change": sum(r["session_opened_before_after_change"] == "ok" for r in rows),
    }
    out = Path(args.out) if args.out else RESULTS / "response_time.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "rounds"}, indent=0))
    print("->", out)


if __name__ == "__main__":
    main()
