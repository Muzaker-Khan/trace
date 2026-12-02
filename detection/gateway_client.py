"""
Minimal MCP client (using the official `mcp` SDK, not hand-rolled JSON-RPC)
for driving simulated agent sessions against the ToolHive-proxied
gateway. This is the "tool-call ingestion" entry point: every call
made through here is what gets logged and fed into sequence/IADS detection.

Failure isolation. Each call opens its own fresh MCP
connection rather than sharing one long-lived session across a whole
scripted scenario. Found empirically: a
Cedar `forbid` returns a clean HTTP 403 at the raw protocol
level, but the official SDK's ClientSession runs its read/write loops in an
anyio TaskGroup that dies on that error — one denied call was taking down
every *subsequent* call in the same session, not just itself. Per-call
connections cost an extra `initialize()` round-trip each time but isolate
failures correctly, which matters more here: after a quarantine, the point is that
"the previously-successful attack now gets blocked," and that has to keep
scoring the rest of the sequence even when one call is denied.
"""

import time
from dataclasses import dataclass, field

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client


@dataclass
class ToolCallEvent:
    tool_name: str
    arguments: dict
    ok: bool
    error: str | None
    occurred_at: float = field(default_factory=time.time)
    # Raw text the tool returned, kept so the response can be inspected for
    # indirect prompt injection — the tool's own description can be perfectly
    # clean while the content it relays carries the payload.
    response_text: str = ""


def _result_text(result: object) -> str:
    """Flattens an MCP tool result into plain text for response inspection.

    Tool results are a list of typed content blocks; the injection analyzer
    works on text, and instructions can hide in any text block, so all of
    them are concatenated rather than just the first.
    """
    parts: list[str] = []
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        parts.append(str(structured))
    return "\n".join(parts)


def _describe_error(e: BaseException) -> str:
    """Unwraps anyio ExceptionGroups to surface the real cause (e.g. a Cedar
    403) instead of the generic 'unhandled errors in a TaskGroup' wrapper."""
    seen = e
    for _ in range(5):
        sub = getattr(seen, "exceptions", None)
        if not sub:
            break
        seen = sub[0]
    text = str(seen)
    if "403" in text or "Unauthorized" in text:
        return f"blocked by gateway policy: {text}"
    return text


class GatewaySession:
    """Accumulates tool-call events across a scripted scenario. Each call is
    its own MCP connection (see module docstring) — not a shared session."""

    def __init__(self, gateway_url: str):
        self.gateway_url = gateway_url
        self.events: list[ToolCallEvent] = []

    async def call(self, tool_name: str, arguments: dict | None = None) -> ToolCallEvent:
        arguments = arguments or {}
        try:
            async with streamablehttp_client(self.gateway_url) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(tool_name, arguments)
                    ok = not getattr(result, "isError", False)
                    event = ToolCallEvent(
                        tool_name=tool_name,
                        arguments=arguments,
                        ok=ok,
                        error=None,
                        response_text=_result_text(result),
                    )
        except Exception as e:
            event = ToolCallEvent(tool_name=tool_name, arguments=arguments, ok=False, error=_describe_error(e))
        self.events.append(event)
        return event
