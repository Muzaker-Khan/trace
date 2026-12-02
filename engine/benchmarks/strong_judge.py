"""A stronger confirming model in the cascade, to test whether a small local judge held results back.

The classifier and every rule stay the same, and the judge still only lowers a flag, so this is the same
monitor with one part swapped. Its calls go through paid_gateway.py, which saves and counts them.

Here and not in trace_engine, because it exists to measure something: the prototype's judge stays local,
so that no text from a deployment has to leave it.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common_text import text_key  # noqa: E402
from trace_engine import detectors as det  # noqa: E402

NAME = "cascade-strong"
MODEL = "gpt-5-mini"
GATEWAY = os.environ.get("TRACE_GATEWAY_URL", "http://127.0.0.1:8898")


class GatewayJudge(det.LLMDetector):
    deterministic = False

    def __init__(self, model: str = MODEL, url: str = GATEWAY):
        super().__init__(model=model, url=url, temperature=0.0, seed=None)

    def ask(self, text: str) -> str:
        body = json.dumps({"model": self.model, "messages": [{"role": "user", "content": det.LLM_PROMPT.format(text=text)}]}).encode()
        # A name per window, so that one trial's spending cap doesn't apply to all of them, and the
        # same window is never paid for twice, whichever experiment asks.
        request = urllib.request.Request(f"{self.url}/t/judge.{text_key(text)}/v1/chat/completions", data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
            return json.loads(response.read())["choices"][0]["message"]["content"] or ""


def register() -> None:
    """Makes the name known to get_detector in this process."""
    if NAME not in det._cache:
        cascade = det.CascadeDetector()
        cascade.name = NAME
        cascade.llm = GatewayJudge()
        det._cache[NAME] = cascade
