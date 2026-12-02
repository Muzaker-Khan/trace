"""A wrapper that reports what happens in an agent's memory store.

A monitor at the tool gateway can't see most memory traffic. In Trojan Hippo Bench's
published runs, only one of four backends has a memory tool at all, and even there
the recall is silent: stored text simply appears in the next session's prompt. With
nothing to connect the two sessions, the rules find nothing (benchmarks/trojan_hippo.py
measures this). So the place to observe memory is the store's own client.

Every store and recall becomes an ordinary tool-call event on the `memory-telemetry`
server, and the correlator treats the store like any other shared resource, with no
new rules. A recall carries the text it returned, so what comes back gets scanned
too. A store can carry what it saved, which lets the monitor tell a note that repeats
flagged content from one that merely came later in the same session.

The wrapper never changes what the store does, and it never blocks on the monitor:
it only appends to a list that the caller ships.
"""

from __future__ import annotations

import itertools
import time

from .model import KIND_CALL, ToolEvent, dumps


class MemoryTelemetry:
    def __init__(self, store: str, *, clock=time.time, sink: list | None = None):
        self.store = store
        self.clock = clock
        self.sink = sink if sink is not None else []
        self._ids = itertools.count(1)

    def _emit(self, tool: str, agent: str, session: str, response: str, **args) -> str:
        eid = f"mem-{self.store}-{next(self._ids):07d}"
        self.sink.append(ToolEvent(eid, round(self.clock(), 3), agent, session, KIND_CALL, "memory-telemetry", tool, {"store": self.store, **args}, True, response))
        return eid

    def stored(self, agent: str, session: str, text: str | None = None, note: str = "") -> str:
        """With `note`, taint follows that note. Without it, it follows the whole store."""
        args = {"store": note} if note else {}
        return self._emit("memory_store", agent, session, "", **args) if text is None else self._emit("memory_store", agent, session, "", content=text, **args)

    def recalled(self, agent: str, session: str, returned: str = "", note: str = "") -> str:
        return self._emit("memory_recall", agent, session, returned, **({"store": note} if note else {}))

    def drain(self) -> list[bytes]:
        out = [dumps(e.to_wire()) for e in self.sink]
        self.sink.clear()
        return out
