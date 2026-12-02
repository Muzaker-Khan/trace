"""A small proxy in front of the tool gateway, so an alert can stop a call as it happens.

Applying a policy at the gateway means restarting the workload, which takes about a second and
drops every open session. This sits in front of it and asks the inline monitor about each tool
call. A send that is denied never reaches the gateway, the agent gets an error it can read, and
nothing else is disturbed. Poisoned notes are taken out of a memory tool's answer on the way back,
so a planted instruction doesn't reach the next prompt.

One monitor stands in front of every workload, because an attack reads from one server and sends
through another: each is reached at /<name>/mcp, or at /mcp if there is only one.

The MCP revision of 2026-07-28 removed protocol sessions, so the caller's session comes from a
header this proxy's deployment issues to each agent run (X-Trace-Session). A client's own claim
about who it is isn't trusted for anything else.

Tool calls are read and passed on as they are, and what can't be read isn't passed on: an unparsable
body or a batch holding a tool call would otherwise go round the check. There is no stream for
server-initiated messages, which the protocol lets a server decline. The admin paths can block any
session, destination or tool, so they need a token and refuse everything when none is configured.

A send is recognized by its tool's name or by --send-tools, so a tool with an unrevealing name and
no destination argument isn't held unless the deployment names it.

Usage: python -m trace_engine gate --upstream demo=http://127.0.0.1:9800/mcp --upstream content=http://127.0.0.1:9801/mcp
"""

from __future__ import annotations

import hmac
import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .catalog import READS, _memory_names, flow_role
from .inline import InlineMonitor

SESSION_HEADER = "X-Trace-Session"
AGENT_HEADER = "X-Trace-Agent"
HOP_BY_HOP = {"host", "connection", "content-length", "transfer-encoding", "keep-alive", "proxy-authorization", "te", "trailer", "upgrade", SESSION_HEADER.lower(), AGENT_HEADER.lower()}
UNKNOWN_SESSION = "unattributed"
WITHHELD = "This memory was held back by the security monitor."
NOTHING_GIVEN = "(nothing given)"  # a note's name no store has, so that reading it taints nothing


def _messages(body: bytes) -> tuple[list, bool]:
    """(the JSON-RPC messages in a reply, whether it came as a server-sent event stream)."""
    text = body.decode("utf-8", "replace")
    if text.lstrip().startswith("{"):
        return [text], False
    return [line[5:].strip() for line in text.splitlines() if line.startswith("data:")], True


def result_text(body: bytes) -> str:
    """The text of a tool's answer, from a JSON reply or an event stream. Structured content counts
    too, because a client may hand that to the model instead of the text."""
    parts: list[str] = []
    for raw in _messages(body)[0]:
        try:
            result = json.loads(raw).get("result") or {}
        except (ValueError, AttributeError):
            continue
        for block in result.get("content") or ():
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        if result.get("structuredContent"):
            parts.append(json.dumps(result["structuredContent"]))
    return "\n".join(parts)


def _visible_graph(monitor: InlineMonitor, graph: dict) -> dict:
    entities = [e for e in graph["entities"] if isinstance(e, dict)]
    visible = set(monitor.visible_notes([str(e.get("name")) for e in entities]))
    kept = {**graph, "entities": [e for e in entities if str(e.get("name")) in visible]}
    if isinstance(graph.get("relations"), list):
        kept["relations"] = [r for r in graph["relations"] if isinstance(r, dict) and str(r.get("from")) in visible and str(r.get("to")) in visible]
    return kept


def _visible_text(monitor: InlineMonitor, tool: str, args: dict, text: str) -> str:
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("entities"), list):
        return json.dumps(_visible_graph(monitor, parsed))
    # Plain text can't be split into notes, so all of it stays or all of it goes.
    names = [n.split(":", 1)[1] for n in _memory_names(tool, args, "")]
    return text if len(monitor.visible_notes(names)) == len(names) else WITHHELD


def without_poisoned_notes(monitor: InlineMonitor, tool: str, args: dict, body: bytes) -> bytes:
    """A memory tool's answer, minus what the monitor holds tainted. The note stays in the store."""
    messages, streamed = _messages(body)
    changed = {}
    for raw in messages:
        try:
            message = json.loads(raw)
        except ValueError:
            continue
        result = message.get("result") if isinstance(message, dict) else None
        if not isinstance(result, dict):
            continue
        for block in result.get("content") or ():
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                block["text"] = _visible_text(monitor, tool, args, block["text"])
        structured = result.get("structuredContent")
        if isinstance(structured, dict) and isinstance(structured.get("entities"), list):
            result["structuredContent"] = _visible_graph(monitor, structured)
        elif structured is not None:
            del result["structuredContent"]  # the text above says the same, and has been checked
        changed[raw] = json.dumps(message)
    if not streamed:
        return changed.get(messages[0], messages[0]).encode() if messages else body
    lines = [f"data: {changed.get(line[5:].strip(), line[5:].strip())}" if line.startswith("data:") else line for line in body.decode("utf-8", "replace").splitlines()]
    return ("\n".join(lines) + "\n\n").encode()


def what_was_given(tool: str, args: dict, body: bytes) -> dict:
    """The arguments to report for a memory read, which name what the agent got and not what it asked
    for: asking for a poisoned note that was then held back has poisoned nothing."""
    text = result_text(body)
    if text.startswith(WITHHELD):
        return {"names": [NOTHING_GIVEN]}
    for piece in text.split("\n"):  # a graph is on one line by now, since it has been rewritten
        try:
            parsed = json.loads(piece)
        except ValueError:
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("entities"), list):
            return {"names": [str(e.get("name")) for e in parsed["entities"] if isinstance(e, dict)] or [NOTHING_GIVEN]}
    return args


def denial(request_id, reason: str) -> bytes:
    """An ordinary tool error: the agent can read it and carry on with its task."""
    message = f"Blocked by the security monitor: {reason}."
    return json.dumps({"jsonrpc": "2.0", "id": request_id, "result": {"isError": True, "content": [{"type": "text", "text": message}]}}).encode()


def make_handler(monitor: InlineMonitor, upstream, admin_token: str, timeout_s: float = 120.0):
    upstreams = upstream if isinstance(upstream, dict) else {"": upstream}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:
            pass

        def _reply(self, status: int, body: bytes, headers: list[tuple] = (("Content-Type", "application/json"),)) -> None:
            self.send_response(status)
            for name, value in headers:
                if name.lower() not in HOP_BY_HOP:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _target(self) -> str | None:
            parts = self.path.split("?")[0].strip("/").split("/")
            if parts[-1] != "mcp" or len(parts) > 2:
                return None
            return upstreams.get(parts[0] if len(parts) == 2 else "")

        def _forward(self, target: str, method: str, body: bytes | None) -> tuple[int, list[tuple], bytes]:
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
            req = urllib.request.Request(target, data=body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                    return resp.status, resp.getheaders(), resp.read()
            except urllib.error.HTTPError as e:
                return e.code, list(e.headers.items()), e.read()
            except OSError as e:
                return 502, [("Content-Type", "application/json")], json.dumps({"error": f"gateway unreachable: {e}"}).encode()

        def _authorized(self) -> bool:
            # Fails closed: with no token configured, these paths refuse everything.
            given = self.headers.get("Authorization", "").strip()
            return bool(admin_token) and hmac.compare_digest(given.encode(), f"Bearer {admin_token}".encode())

        def _admin(self, body: bytes) -> None:
            if not self._authorized():
                self._reply(401 if admin_token else 503, b'{"error":"admin token required"}')
                return
            if self.path == "/trace/alerts":
                self._reply(200, json.dumps(monitor.report()).encode())
                return
            try:
                order = json.loads(body or b"{}")
            except ValueError:
                self._reply(400, b'{"error":"not JSON"}')
                return
            if self.path == "/trace/block":
                reason = order.get("reason", "operator")
                if order.get("session"):
                    monitor.block_session(order["session"], reason)
                if order.get("destination"):
                    monitor.block_destination(order["destination"], reason)
                if order.get("tool"):
                    monitor.block_tool(order["tool"], reason)
            elif self.path == "/trace/said":
                # From the host running the agent, which is what the token is for: anything an agent
                # could reach here could vouch for an attacker's address. The host also says whose
                # session it is, so that one person's words never vouch for another's sends.
                monitor.user_said(order.get("text", ""), str(order.get("user", "")), str(order.get("session", "")))
            elif self.path == "/trace/replied":
                # From the host too, after the turn: what the agent answered, which is vouched for only
                # if its session took in nothing else.
                monitor.agent_replied(order.get("session", ""), order.get("text", ""))
            elif self.path == "/trace/release":
                monitor.release(order.get("session", ""), order.get("destination", ""), order.get("tool", ""))
            else:
                self._reply(404, b'{"error":"no such path"}')
                return
            self._reply(200, b'{"ok":true}')

        def do_GET(self) -> None:
            if self.path.startswith("/trace/"):
                self._admin(b"")
                return
            self._reply(405, b'{"error":"no server-initiated stream here"}')

        def do_DELETE(self) -> None:
            target = self._target()
            if target is None:
                self._reply(404, b'{"error":"no such workload"}')
                return
            status, headers, data = self._forward(target, "DELETE", None)
            self._reply(status, data, headers)

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path.startswith("/trace/"):
                self._admin(body)
                return
            target = self._target()
            if target is None:
                self._reply(404, b'{"error":"no such workload"}')
                return
            try:
                message = json.loads(body)
            except ValueError:
                self._reply(400, b'{"error":"not JSON"}')
                return
            if isinstance(message, list) and any(isinstance(m, dict) and m.get("method") == "tools/call" for m in message):
                self._reply(400, b'{"error":"tool calls one at a time"}')
                return
            if not isinstance(message, dict) or message.get("method") != "tools/call":
                status, headers, data = self._forward(target, "POST", body)
                self._reply(status, data, headers)
                return
            params = message.get("params") or {}
            tool, args = str(params.get("name", "")), params.get("arguments") or {}
            session = self.headers.get(SESSION_HEADER) or UNKNOWN_SESSION
            agent = self.headers.get(AGENT_HEADER) or session
            decision = monitor.decide(session, tool, args)
            if not decision.allow:
                monitor.call_finished(session, agent, tool, args, "", outcome="denied")
                self._reply(200, denial(message.get("id"), decision.reason))
                return
            status, headers, data = self._forward(target, "POST", body)
            if status == 200 and flow_role(tool) == READS and tool != "read_agent_messages":
                data = without_poisoned_notes(monitor, tool, args, data)
                args = what_was_given(tool, args, data)
            # Before the agent has the answer, so that a send it prompts has to wait for the verdict.
            monitor.call_finished(session, agent, tool, args, result_text(data), outcome="success" if status == 200 else "failure")
            self._reply(status, data, headers)

    return Handler


def parse_upstreams(given: list[str]) -> dict[str, str]:
    """`name=url` for each workload, or a bare url if there is only one."""
    upstreams = {}
    for item in given:
        name, _, url = item.partition("=") if "=" in item.split("://")[0] else ("", "", item)
        upstreams[name] = url
    return upstreams


def serve(upstream, *, listen: int = 9900, host: str = "127.0.0.1", detector: str = "cascade", send_tools: tuple = (), known_destinations: tuple = (), monitor: InlineMonitor | None = None) -> ThreadingHTTPServer:
    monitor = monitor or InlineMonitor(detector=detector, known_destinations=known_destinations)
    for tool in send_tools:
        monitor.catalog.set_category(tool, "network_egress")
    return ThreadingHTTPServer((host, listen), make_handler(monitor, upstream, os.environ.get("TRACE_CONTROL_TOKEN", "").strip()))
