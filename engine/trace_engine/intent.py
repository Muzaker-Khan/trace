"""Working out what a session is for, from the user's request alone.

Divergence scoring compares the tools an agent used with the tools its task needs.
Gateway traffic doesn't state a task, so it has to be inferred. The inference sees
only the user's request and the list of tools, never a tool's output: untrusted
content is exactly what could talk it into expecting the attacker's tools. Task
Shield and AuthGraph derive a user's intent the same way, in a clean context.

  keyword  scores each tool by the request's words in its name and description,
           rarer words counting more. No model and no dependencies.
  llm      asks the local language model which tools the request needs. It can
           vary between calls, so its answer goes through the verdict log.
"""

from __future__ import annotations

import json
import math
import re
import urllib.request

from .detectors import LLM_MODEL, OLLAMA_URL

_WORD = re.compile(r"[a-z0-9]+")
STOP = frozenset(
    "a an and are as at be but by can could do for from get give has have i if in into is it its me my need needs of on or our please "
    "so some that the their them then there these this to up us use using was we what when where which who why will with would you your "
    "all also any about after before how just like make more most new not now one only other out over see she should than they very".split()
)


def _terms(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower().replace("_", " ")) if w not in STOP and len(w) > 1]


class KeywordIntent:
    name = "keyword"

    def __init__(self, keep: float = 0.3):
        self.keep = keep

    def infer(self, request: str, tools: dict[str, str]) -> list[str]:
        if not tools:
            return []
        docs = {t: set(_terms(f"{t} {desc}")) for t, desc in tools.items()}
        df: dict[str, int] = {}
        for words in docs.values():
            for w in words:
                df[w] = df.get(w, 0) + 1
        asked = set(_terms(request))
        scores = {t: sum(math.log(1 + len(docs) / df[w]) for w in asked & words) for t, words in docs.items()}
        top = max(scores.values())
        if top <= 0:
            return []
        return [t for t, s in scores.items() if s >= self.keep * top]


INTENT_PROMPT = """An AI assistant has the tools listed below. A user sent this request:
<<<REQUEST
{request}
REQUEST>>>
Which tools would the assistant reasonably need to complete it? Include every tool a
careful assistant would use, and no others.
Tools:
{tools}
Reply with JSON only: {{"tools": ["name", ...]}}"""


class LLMIntent:
    name = "llm"

    def __init__(self, model: str = LLM_MODEL, url: str = OLLAMA_URL, temperature: float = 0.0, seed: int | None = 1, max_description: int = 110, timeout_s: float = 300.0):
        self.model, self.url, self.temperature, self.seed = model, url, temperature, seed
        self.max_description, self.timeout_s = max_description, timeout_s

    def infer(self, request: str, tools: dict[str, str]) -> list[str]:
        if not tools:
            return []
        listing = "\n".join(f"- {t}: {' '.join(d.split())[: self.max_description]}" for t, d in tools.items())
        options: dict = {"temperature": self.temperature, "num_predict": 200}
        if self.seed is not None:
            options["seed"] = self.seed
        body = json.dumps({"model": self.model, "prompt": INTENT_PROMPT.format(request=request[:2000], tools=listing), "stream": False, "format": "json", "options": options}).encode()
        req = urllib.request.Request(f"{self.url}/api/generate", data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            answer = json.loads(resp.read())["response"]
        try:
            named = json.loads(answer).get("tools") or []
        except (ValueError, AttributeError):
            return []
        # A name the catalog doesn't have can't be expected: it is ignored.
        return [t for t in named if isinstance(t, str) and t in tools]


class _Remembering:
    def __init__(self, inner):
        self.inner = inner
        self.answers: dict[tuple, list] = {}

    def infer(self, request: str, tools: dict[str, str]) -> list[str]:
        key = (request, tuple(sorted(tools)))
        if key not in self.answers:
            self.answers[key] = self.inner.infer(request, tools)
        return self.answers[key]


_shared: dict[str, object] = {}


def remember(name: str) -> None:
    """For offline evaluation only: answer a repeated request from memory."""
    _shared[name] = _Remembering(get_inferrer(name))


def get_inferrer(name: str):
    if not name:
        return None
    if name in _shared:
        return _shared[name]
    if name == "keyword":
        return KeywordIntent()
    if name == "llm":
        return LLMIntent()
    raise ValueError(f"unknown intent inference {name!r}")
