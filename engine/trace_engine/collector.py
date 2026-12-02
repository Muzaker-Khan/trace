"""ToolHive audit-log collector: the gateway's own record of every tool call,
continuously, into the correlation engine.

This is the SIEM's primary telemetry source. Before it, TRACE only saw tool
calls its own scripted scenarios made (the MCP-XDR research report,
2026-10-25 §3.2: "continuous, passive capture of every gateway tool call" —
missing). ToolHive writes one JSON line per audited request into the
workload's log file when started with `--audit-config` (see
mcp-siem/proxy/audit-config.json); verified on ToolHive v0.49.0:

  {"level":"AUDIT","msg":"audit_event","audit_id":"…","type":"mcp_tool_call",
   "outcome":"success"|"denied"|…,"component":"demo-target",
   "source":{"value":"172.17.0.1"},"subjects":{"user_id":"root"},
   "target":{"name":"send_email",…},
   "data":{"request":{…JSON-RPC…},"response":"event: message\\ndata: {…}"}}

Audit events are unsampled (ToolHive's OpenTelemetry traces default to 10 %
sampling), carry the policy outcome — so blocked attempts are visible — and,
with request/response data enabled, the arguments and returned content the
engine's detections need.

Sessions: the MCP 2026-07-28 revision removed protocol sessions, so a call
is grouped by its W3C trace id (`params._meta.traceparent`) when the client
sends one, and otherwise by (client, server) with a new session after
SESSION_GAP_S of inactivity — classic sessionization.

PDC(fault-tolerance, consistency): byte offsets per file are stored in Redis
only AFTER the events are on the partition streams, so a crash re-sends
rather than loses; the audit_id becomes the event id, so a re-sent call
produces the same alert ids and the sink drops the repeats.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from .distributed import Keys, _redis
from .integrity import ChainWriter
from .live import LIVE_RUN, live_plan
from .model import dumps
from .partitioning import partition_of

SESSION_GAP_S = 300.0
STREAM_MAXLEN = 20_000
DISORDER_S = 5.0


def _epoch(iso: str) -> float:
    """RFC 3339 with nanoseconds (ToolHive) -> epoch seconds."""
    s = iso.rstrip("Z")
    main, _, frac = s.partition(".")
    base = datetime.fromisoformat(main).replace(tzinfo=timezone.utc).timestamp()
    return base + (float("0." + frac) if frac else 0.0)


def _response_text(resp) -> str:
    """Tool output as text. ToolHive records the raw HTTP body: an SSE frame
    ("event: message\\ndata: {json-rpc}") for streamable HTTP, or a JSON
    object (e.g. the 403 error of a denied call)."""
    if not resp:
        return ""
    if isinstance(resp, dict):
        msg = resp.get("result") or resp.get("error") or resp
        return json.dumps(msg)[:8192]
    parts: list[str] = []
    for line in str(resp).splitlines():
        if not line.startswith("data:"):
            continue
        try:
            rpc = json.loads(line[5:].strip())
        except ValueError:
            parts.append(line[5:].strip())
            continue
        result = rpc.get("result") or {}
        for block in result.get("content") or []:
            if isinstance(block.get("text"), str):
                parts.append(block["text"])
        if result.get("structuredContent") is not None and not parts:
            parts.append(json.dumps(result["structuredContent"]))
    return "\n".join(parts)


def trace_id(request: dict) -> str | None:
    """W3C traceparent "00-<trace-id>-<span-id>-<flags>" -> trace-id."""
    meta = ((request or {}).get("params") or {}).get("_meta") or {}
    tp = meta.get("traceparent")
    if isinstance(tp, str) and tp.count("-") == 3:
        return tp.split("-")[1]
    return None


def parse_audit_line(line: str) -> dict | None:
    """One ToolHive log line -> the audit fields TRACE uses, or None."""
    line = line.strip()
    if not line.startswith("{") or '"audit_event"' not in line:
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if d.get("msg") != "audit_event" or d.get("type") != "mcp_tool_call":
        return None
    data = d.get("data") or {}
    request = data.get("request") or {}
    params = request.get("params") or {}
    subjects = d.get("subjects") or {}
    return {
        "id": d.get("audit_id"),
        "ts": _epoch(d.get("time") or d.get("logged_at")),
        "client": f"{subjects.get('user_id') or subjects.get('user') or 'unknown'}@{(d.get('source') or {}).get('value', '?')}",
        "server": d.get("component") or "unknown",
        "tool": (d.get("target") or {}).get("name") or params.get("name") or "",
        "args": params.get("arguments") or {},
        "response": _response_text(data.get("response")),
        "outcome": d.get("outcome") or "",
        "trace": trace_id(request),
    }


class Sessionizer:
    """(client, server) -> current session id; a gap longer than
    SESSION_GAP_S starts a new one. State lives in Redis so a restarted
    collector continues the same sessions."""

    def __init__(self, r, key: str):
        self.r = r
        self.key = key
        raw = r.get(key)
        self.state: dict[str, list] = json.loads(raw) if raw else {}

    def session_for(self, a: dict) -> str:
        if a["trace"]:
            return f"gw:trace:{a['trace']}"
        k = f"{a['client']}|{a['server']}"
        n, last = self.state.get(k, [0, -1e18])
        if a["ts"] - last > SESSION_GAP_S:
            n += 1
        self.state[k] = [n, max(last, a["ts"])]
        return f"gw:{a['server']}:{a['client']}:{n}"

    def save(self, pipe) -> None:
        pipe.set(self.key, json.dumps(self.state))


class AuditCollector:
    """`seal` (a ChainWriter, see integrity.py) makes the audit trail tamper-evident:
    each raw log line gets a tag on its own stream, so a line later edited or removed
    from the gateway's log no longer matches. A deployment supplies the first key
    through TRACE_AUDIT_KEY and keeps a copy away from this machine."""

    def __init__(self, url: str, log_dir: str, partitions: int, seal: ChainWriter | None = None, run: str = LIVE_RUN):
        self.seal = seal
        self.r = _redis(url)
        self.k = Keys(run)
        self.dir = Path(log_dir)
        self.partitions = partitions
        self.plan = live_plan()
        self.sessions = Sessionizer(self.r, self.k.collector_sessions)
        self.events = 0
        self.denied = 0

    def poll_once(self) -> int:
        offsets = {k.decode(): int(v) for k, v in self.r.hgetall(self.k.collector_offsets).items()}
        new_offsets: dict[str, int] = {}
        batches: dict[int, list[bytes]] = {}
        sealed: list[tuple] = []
        max_ts = None
        sent = 0
        for path in sorted(self.dir.glob("*.log")):
            name = path.name
            size = path.stat().st_size
            start = offsets.get(name, 0)
            if size < start:  # truncated/rotated: start over
                start = 0
            if size == start:
                continue
            with path.open("rb") as f:
                f.seek(start)
                chunk = f.read(size - start)
            # Only complete lines; a half-written last line is read next time.
            end = chunk.rfind(b"\n") + 1
            if end == 0:
                continue
            for raw in chunk[:end].splitlines():
                a = parse_audit_line(raw.decode("utf-8", "replace"))
                if not a or not a["id"] or not a["tool"]:
                    continue
                if self.seal is not None:
                    seq, tag = self.seal.seal(raw)
                    sealed.append((seq, tag, a["id"]))
                session = self.sessions.session_for(a)
                ev = {"id": a["id"], "ts": round(a["ts"], 3), "a": a["client"], "s": session, "k": "call", "sv": a["server"], "t": a["tool"]}
                if a["args"]:
                    ev["ar"] = a["args"]
                if a["response"]:
                    ev["r"] = a["response"]
                if a["outcome"]:
                    ev["out"] = a["outcome"]
                    if a["outcome"] != "success":
                        ev["ok"] = False
                        self.denied += a["outcome"] == "denied"
                key = session if self.plan.partition_key == "session" else a["client"]
                batches.setdefault(partition_of(key, self.partitions), []).append(dumps(ev))
                max_ts = a["ts"] if max_ts is None else max(max_ts, a["ts"])
                sent += 1
            new_offsets[name] = start + end
        if not new_offsets:
            return 0
        pipe = self.r.pipeline(transaction=False)
        now = time.time()
        for p, evs in batches.items():
            pipe.xadd(self.k.ev(p), {b"b": b"[" + b",".join(evs) + b"]", b"n": len(evs), b"i": repr(now)}, maxlen=STREAM_MAXLEN, approximate=True)
        if max_ts is not None:
            # PDC(synchronization): the collector is a router too, so it
            # emits the in-band watermark behind what it just sent.
            for p in range(self.partitions):
                pipe.xadd(self.k.ev(p), {b"wm": repr(max_ts - DISORDER_S)}, maxlen=STREAM_MAXLEN, approximate=True)
        for seq, tag, audit_id in sealed:
            pipe.xadd(self.k.audit_chain, {b"s": seq, b"t": tag, b"a": audit_id}, maxlen=STREAM_MAXLEN * 10, approximate=True)
        pipe.execute()  # events first ...
        pipe = self.r.pipeline(transaction=False)
        pipe.hset(self.k.collector_offsets, mapping={k: str(v) for k, v in new_offsets.items()})  # ... offsets second
        self.sessions.save(pipe)
        self.events += sent
        pipe.set(self.k.collectorstats, dumps({"events": self.events, "denied": self.denied, "files": len(list(self.dir.glob("*.log"))), "at": now}))
        pipe.execute()
        return sent

    def run(self, interval_s: float = 0.5) -> None:
        print(f"[trace-engine] audit collector tailing {self.dir}/*.log into {LIVE_RUN}", flush=True)
        while True:
            try:
                self.poll_once()
            except FileNotFoundError:
                pass
            time.sleep(interval_s)


def run_collector(url: str, log_dir: str, partitions: int) -> None:
    key = os.environ.get("TRACE_AUDIT_KEY", "").strip()
    seal = ChainWriter(hashlib.sha256(key.encode()).digest(), f"{socket.gethostname()}-{int(time.time())}") if key else None
    if seal is None:
        print("[trace-engine] TRACE_AUDIT_KEY not set: audit trail is not tamper-evident", flush=True)
    AuditCollector(url, log_dir, partitions, seal).run()
