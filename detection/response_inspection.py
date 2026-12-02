"""
Indirect prompt-injection detection on tool *responses*.

The scanner inspects what a tool *claims to be* (its description). This inspects
what a tool actually *returns*. The distinction matters because the most
realistic version of this attack doesn't involve a malicious MCP server at
all: a perfectly honest server relays attacker-controlled content — a support
ticket a stranger filed, a web page, a shared document — and the instructions
ride in on that data. Static analysis of the server cannot see it, because at
scan time the payload isn't there yet.

Detection logic is deliberately NOT reimplemented here. It calls the scanner
service's /analyze endpoint so static and runtime paths score identical text
identically; a second copy of the patterns would drift, and "caught in a
description but missed in a response" is exactly the gap an attacker uses.
"""

import asyncio
import os
from dataclasses import dataclass

import httpx

SCANNER_URL = os.environ.get("TRACE_SCANNER_URL", "http://host.docker.internal:8100")
MAX_CONCURRENT_ANALYSES = 8


@dataclass
class ResponseInjectionFinding:
    tool_name: str
    severity: str
    confidence: float
    categories: list[str]
    reason: str
    excerpt: str


async def inspect_responses(events: list) -> list[ResponseInjectionFinding]:
    """Analyze each tool response captured during a session.

    Never raises: response inspection is an enrichment layer on top of the
    sequence/IADS scoring, so if the analyzer is unreachable the session
    still gets scored rather than failing outright.

    The responses are independent, so they are analysed
    concurrently rather than one round-trip after another — session latency
    becomes the slowest single analysis instead of the sum of all of them. A
    semaphore caps requests in flight so one long session can't flood the
    scanner. Results keep the session's call order regardless of which
    request finishes first.
    """
    sem = asyncio.Semaphore(MAX_CONCURRENT_ANALYSES)

    async def analyse(client: httpx.AsyncClient, event) -> ResponseInjectionFinding | None:
        text = getattr(event, "response_text", "") or ""
        if not text.strip():
            return None
        try:
            async with sem:
                resp = await client.post(
                    f"{SCANNER_URL}/analyze",
                    json={"text": text, "source": f"tool_response:{event.tool_name}"},
                )
            if resp.status_code != 200:
                return None
            data = resp.json()
        except Exception:
            return None

        if not data.get("flagged"):
            return None

        signals = data.get("signals") or []
        top = max(signals, key=lambda s: s.get("confidence", 0), default={})
        return ResponseInjectionFinding(
            tool_name=event.tool_name,
            severity=data.get("severity", "medium"),
            confidence=data.get("confidence", 0.0),
            categories=data.get("categories", []),
            reason=top.get("reason", "injection indicators in tool response"),
            excerpt=top.get("excerpt", "")[:300],
        )

    async with httpx.AsyncClient(timeout=10.0) as client:
        results = await asyncio.gather(*(analyse(client, e) for e in events))
    return [r for r in results if r is not None]
