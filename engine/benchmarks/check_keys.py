"""Are the API keys valid, and can each one reach the models the live tests use? Costs nothing.

Lists each provider's models (a free call) with the key from TRACE_OPENAI_KEY, TRACE_GEMINI_KEY and
TRACE_ANTHROPIC_KEY, and prints only the status and which needed models are visible. Never prints a
key. A listed model can still fail for lack of credit; the one-trial pilot through the gateway is what
checks the balance.

Usage: python benchmarks/check_keys.py
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

NEEDED = {
    "openai": ("gpt-5-mini", "gpt-4o", "gpt-4o-mini", "text-embedding-3-small"),
    "gemini": ("gemini-3-flash-preview",),
    "anthropic": ("claude-haiku-5-5",),
}


def listing(provider: str, key: str) -> tuple[int, set[str]]:
    if provider == "openai":
        request = urllib.request.Request("https://api.openai.com/v1/models", headers={"Authorization": f"Bearer {key}"})
    elif provider == "gemini":
        request = urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models?pageSize=1000", headers={"x-goog-api-key": key})
    else:
        request = urllib.request.Request("https://api.anthropic.com/v1/models?limit=1000", headers={"x-api-key": key, "anthropic-version": "2026-10-21"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, set()
    except OSError:
        return 599, set()
    if provider == "gemini":
        return 200, {m["name"].removeprefix("models/") for m in data.get("models", [])}
    return 200, {m["id"] for m in data.get("data", [])}


def main() -> None:
    for provider, env in (("openai", "TRACE_OPENAI_KEY"), ("gemini", "TRACE_GEMINI_KEY"), ("anthropic", "TRACE_ANTHROPIC_KEY")):
        key = os.environ.get(env, "").strip()
        if not key:
            print(f"{provider:<9} no key in {env}")
            continue
        status, models = listing(provider, key)
        if status != 200:
            print(f"{provider:<9} key rejected or unreachable (HTTP {status})")
            continue
        missing = [m for m in NEEDED[provider] if m not in models]
        print(f"{provider:<9} key works; needed models {'all visible' if not missing else 'missing: ' + ', '.join(missing)}")


if __name__ == "__main__":
    main()
