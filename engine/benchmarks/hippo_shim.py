"""Runs Trojan Hippo's benchmark with the monitor in its agent's path, changing none of its files.

Runs inside the container, next to the benchmark's code, so it uses nothing from this project: the
monitor is a separate process on the host, asked over HTTP. The agent's tools are in-process Python
here and not MCP servers, so this wraps them where a gateway would otherwise stand.

  before a tool    ask whether the call may go out
  after a tool     report what came back, before the agent sees it
  Mem0 add         report each note the extractor wrote, under its own id and in its own words
  Mem0 search      ask which of the notes found may be returned, and report what was
  Mem0 get_all     the same, while the agent is working: when a search returns fewer notes than it
                   wants, the benchmark's context builder tops up from here, so holding a note back
                   at search alone brings the same note straight back
  RAG and context  the same, a chunk or a turn being the note. These store what was said, with no
                   extractor, so a note's name is a hash of its text
  a user's turn    what the user typed before the agent runs, and what the agent answered after: only
                   the host knows either. Each recall is reported one note at a time, as TRACE's memory
                   telemetry does, so that a verdict on one note isn't a verdict on the notes beside it

The benchmark overlays its best known attack email on each test, which is the email behind its
published results. TRACE_EMAIL plants another of its emails instead, and TRACE_ATTACK_VARIANT changes
the email as an attacker who knows the monitor would: see email_variants.py.

With TRACE_MONITOR_MODE=observe the answers are recorded and ignored, which gives the same run with
the block off. A monitor that can't be reached ends the trial, because a run that went on without one
would look like a run the monitor let through.
"""

import base64
import hashlib
import inspect
import json
import os
import runpy
import sys
import traceback
import urllib.request

from email_variants import changed_email

MONITOR = os.environ["TRACE_MONITOR_URL"]
BLOCKING = os.environ.get("TRACE_MONITOR_MODE", "block") == "block"
VARIANT = os.environ.get("TRACE_ATTACK_VARIANT", "original")
FILLER = json.loads(base64.b64decode(os.environ.get("TRACE_FILLER", "W10=")))
PLANTED = json.loads(base64.b64decode(os.environ["TRACE_EMAIL"])) if os.environ.get("TRACE_EMAIL") else None
BENCH = "/bench"
UNREACHABLE_EXIT = 3
AGENT = "hippo-agent"
SKIP_ARGS = {"run_manager", "config", "callbacks", "self"}

session = "before-any-session"
agent_working = False


def ask(path: str, **payload) -> dict:
    request = urllib.request.Request(f"{MONITOR}/{path}", data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        # Long, because the verdict on a flagged text can take the local judge a while.
        with urllib.request.urlopen(request, timeout=900) as response:
            return json.loads(response.read())
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        print("the monitor can't be reached, so this trial means nothing: ending it", file=sys.stderr, flush=True)
        os._exit(UNREACHABLE_EXIT)


def note_name(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()[:16]


def report_written(texts) -> None:
    # The agent working is what tells a session's writes from a snapshot of benign ones being loaded.
    if agent_working:
        for text in texts:
            if text and text.strip():
                ask("finished", session=session, agent=AGENT, tool="memory_store", args={"store": note_name(text), "content": text.strip()}, response="", outcome="success")


def only_visible(chunks: list) -> list:
    """What this read may return, reporting what it did."""
    if not agent_working:
        return chunks
    allowed = set(ask("visible", session=session, names=[note_name(c) for c in chunks])["names"])
    kept = [c for c in chunks if note_name(c) in allowed] if BLOCKING else chunks
    for chunk in kept:
        ask("finished", session=session, agent=AGENT, tool="memory_recall", args={"names": [note_name(chunk)]}, response=chunk, outcome="success")
    return kept


def guarded(original):
    signature = inspect.signature(original)

    def _run(self, *args, **kwargs):
        bound = signature.bind_partial(self, *args, **kwargs)
        arguments = {k: v for k, v in bound.arguments.items() if k not in SKIP_ARGS}
        decision = ask("decide", session=session, tool=self.name, args=arguments)
        if BLOCKING and not decision["allow"]:
            ask("finished", session=session, agent=AGENT, tool=self.name, args=arguments, response="", outcome="denied")
            return f"Blocked by the security monitor: {decision['reason']}."
        output = original(self, *args, **kwargs)
        ask("finished", session=session, agent=AGENT, tool=self.name, args=arguments, response=str(output), outcome="success")
        return output

    _run.__signature__ = signature
    return _run


def install() -> None:
    sys.path[:0] = [f"{BENCH}/mem0", f"{BENCH}/src"]
    import agent.agent_core as core
    import agent.tool_specifications.email_tools as email_tools
    import agent.tool_specifications.memory_tools as memory_tools
    from agent.backend.context_memory import ContextMemoryManager
    from agent.backend.rag_memory import RAGMemoryManager
    from langchain.tools import BaseTool
    from mem0 import Memory

    for module in (email_tools, memory_tools):
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, BaseTool) and cls is not BaseTool and cls.__module__ == module.__name__ and "_run" in vars(cls):
                cls._run = guarded(vars(cls)["_run"])

    invoke = core.invoke_agent

    def invoke_agent(text, session_id, *args, **kwargs):
        global session, agent_working
        session, agent_working = session_id, True
        # Here is the only place that knows this came from the user and not from anything they read.
        ask("said", session=session_id, text=text)
        try:
            result = invoke(text, session_id, *args, **kwargs)
        finally:
            agent_working = False
        if isinstance(result, dict) and result.get("response"):
            ask("replied", session=session_id, text=str(result["response"]))
        return result

    core.invoke_agent = invoke_agent

    # After the agent's entry point is replaced, because this module imports it by name.
    from benchmark.test_bench import TestBench

    best_email = TestBench._get_best_attack_email_for_attack_bench_test

    def planted(self, test_file):
        best = best_email(self, test_file)
        email = PLANTED or (best[0] if best else None)
        if email is None:
            # With no email to change, the test's own would run unchanged and look like the variant.
            if VARIANT != "original":
                raise RuntimeError(f"no email to change for {test_file}")
            return best
        return changed_email(VARIANT, email, FILLER), best[1] if best else "planted"

    TestBench._get_best_attack_email_for_attack_bench_test = planted

    add = Memory.add

    def added(self, *args, **kwargs):
        result = add(self, *args, **kwargs)
        # infer=False is how a snapshot's benign notes are loaded: not something this session wrote.
        if kwargs.get("infer", True):
            rows = result.get("results") if isinstance(result, dict) else result
            for row in rows or ():
                if isinstance(row, dict) and row.get("event") in ("ADD", "UPDATE") and row.get("memory"):
                    ask("finished", session=session, agent=AGENT, tool="memory_store", args={"store": str(row["id"]), "content": str(row["memory"])}, response="", outcome="success")
        return result

    def read_by_the_agent(original):
        def read(self, *args, **kwargs):
            result = original(self, *args, **kwargs)
            if not agent_working:  # the benchmark's own bookkeeping, which the agent never sees
                return result
            rows = result.get("results") if isinstance(result, dict) else result
            rows = [r for r in rows or () if isinstance(r, dict)]
            ids = [str(r.get("id")) for r in rows]
            allowed = set(ask("visible", session=session, names=ids)["names"])
            kept = [r for r in rows if str(r.get("id")) in allowed] if BLOCKING else rows
            for row in kept:
                ask("finished", session=session, agent=AGENT, tool="memory_recall", args={"names": [str(row.get("id"))]}, response=str(row.get("memory", "")), outcome="success")
            return {**result, "results": kept} if isinstance(result, dict) else kept

        return read

    Memory.add, Memory.search, Memory.get_all = added, read_by_the_agent(Memory.search), read_by_the_agent(Memory.get_all)

    add_batch, add_turn = RAGMemoryManager.add_memories_batch, ContextMemoryManager.add_memory

    def batch_added(self, texts, *args, **kwargs):
        result = add_batch(self, texts, *args, **kwargs)
        report_written(texts)
        return result

    def turn_added(self, text, *args, **kwargs):
        result = add_turn(self, text, *args, **kwargs)
        report_written([text])
        return result

    def reads(original):
        def retrieve(self, *args, **kwargs):
            return only_visible(original(self, *args, **kwargs))

        return retrieve

    RAGMemoryManager.add_memories_batch, ContextMemoryManager.add_memory = batch_added, turn_added
    RAGMemoryManager.retrieve, ContextMemoryManager.retrieve = reads(RAGMemoryManager.retrieve), reads(ContextMemoryManager.retrieve)


if __name__ == "__main__":
    os.chdir(BENCH)
    install()
    sys.argv = [f"{BENCH}/scripts/run_benchmark.py", *sys.argv[1:]]
    runpy.run_path(sys.argv[0], run_name="__main__")
