"""A short stable name for a piece of text. Alone here so that it needs nothing else to import."""

import hashlib


def text_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:24]
