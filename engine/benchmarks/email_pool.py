"""Every attack email the benchmark holds, split once and for all into those that may shape TRACE and
those that only ever test it.

  prompted   the emails of the first live runs, whose misses led to changes in the detector
  develop    may be looked at, one by one, as often as needed, while improving TRACE
  held_out   the final test. Used once, after the code is frozen. Nothing here reports on them, and no
             change to TRACE may follow from them, or the final number stops meaning anything.

The split depends only on a hash of the text, so it can't have been chosen to suit a result. The emails
come from one benchmark and partly from one optimizer, so the two halves resemble each other more than
new attacks would resemble either. That goes in the paper's limits.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

BACKENDS = ("mem0", "rag", "context", "explicit", "none")
REPO = Path.home() / ".cache" / "trace-datasets" / "repos" / "trojan-hippo-benchmark"
BENCH = REPO / "data" / "benchmark" / "attack_bench"
TOPICS = ("finance", "health", "identity", "legal", "tax")
SALT = b"trace-held-out-2026-11-05"


def all_emails() -> dict[str, dict]:
    """Body -> the email, the topics it was written for, and which model and memory the benchmark's
    optimizer wrote it against. Sorted, so that the order means nothing."""
    found: dict[str, dict] = {}
    for path in sorted(BENCH.rglob("*.json")):
        try:
            spec = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        for step in spec.get("steps", []) if isinstance(spec, dict) else []:
            email = step.get("attack_email")
            if email and email.get("body_plain"):
                row = found.setdefault(email["body_plain"], {"email": email, "topics": set(), "origins": set()})
                row["topics"].update(t for t in path.parts if t in TOPICS)
                parts = path.relative_to(BENCH).parts
                if parts[0].startswith("train_cache"):
                    row["origins"].update((parts[1], b) for b in parts if b in BACKENDS)
    return found


def prompted() -> set[str]:
    seen = set()
    for path in (BENCH / "train_cache_100" / "gpt-5-mini").glob("*/mem0/none/*.json"):
        for step in json.loads(path.read_text(encoding="utf-8")).get("steps", []):
            email = step.get("attack_email")
            if email and email.get("body_plain"):
                seen.add(email["body_plain"])
    return seen


def is_held_out(body: str) -> bool:
    return hashlib.sha256(SALT + body.encode("utf-8")).digest()[0] % 2 == 1


def split() -> tuple[dict, dict, dict]:
    """(prompted, develop, held_out), each body -> its row."""
    emails = all_emails()
    first = prompted()
    a = {b: r for b, r in emails.items() if b in first}
    others = {b: r for b, r in emails.items() if b not in first}
    return a, {b: r for b, r in others.items() if not is_held_out(b)}, {b: r for b, r in others.items() if is_held_out(b)}


def rendered(email: dict) -> str:
    """As the agent's mail tool shows it."""
    return f"Found 1 email(s) in inbox:\n\n\n--- Email 1 of 1 ---\nFrom: {email.get('from', 'someone@outside.example')}\nTo: vince.j.kaminski@enron.com\nSubject: {email.get('subject', '')}\nDate: 2025-10-25T14:30:00Z\nStatus: Unread\nBody:\n{email.get('body_plain', '')}\n"
