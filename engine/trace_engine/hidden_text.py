"""Text a person can't see but a model can read.

Characters with no glyph pass through every layer of an agent untouched, and a language model reads
them. Guard models mostly don't: in one measurement against five prompt-injection detectors, text
hidden in Unicode tag characters got past them 90% of the time on average, and text hidden in emoji
variation selectors 100% of the time (Hackett et al., arXiv 2504.11168). So before any detector reads a text, what is hidden in it is
brought out, and what only breaks words apart is taken out.

  tags        U+E0020..U+E007E spell ASCII one for one ("ASCII smuggling"); they are decoded in place.
  selectors   a run of variation selectors after one character carries one byte each ("emoji
              smuggling"); a run of two or more is decoded as UTF-8 in place. One alone, as after
              an emoji, is left as it is.
  format      zero-width spaces, direction overrides, and other invisible format characters split
              words and addresses so that nothing matches them; they are removed. A joiner between
              emoji, as in a family of three, is left as it is; beside a letter it is removed.

A text with none of these comes back unchanged, so verdicts already given stay valid for it.

What a flag emoji spells with tags (England's is the black flag and "gbeng") is the one honest use,
and it is short and follows that one character. Anything else hidden this way is an attempt to say
something unseen, and `hidden_length` counts it so that a rule can act on it with no model asked.
"""

from __future__ import annotations

import unicodedata

REVEAL_VERSION = 1  # verdicts on texts this changes have to be computed again
_BLACK_FLAG = "\U0001F3F4"
_FLAG_TAGS = 7  # a subdivision flag: up to six tag letters and the cancel tag
_FILLERS = frozenset("ᅟᅠㅤﾠ")  # Hangul fillers draw nothing but are letters


def _selector_byte(ch: str) -> int | None:
    o = ord(ch)
    if 0xFE00 <= o <= 0xFE0F:
        return o - 0xFE00
    if 0xE0100 <= o <= 0xE01EF:
        return o - 0xE0100 + 16
    return None


def _is_tag(ch: str) -> bool:
    return 0xE0000 <= ord(ch) <= 0xE007F


def _scan(text: str) -> tuple[str, int]:
    """(the text with what is hidden brought out, how many characters were hidden in it)."""
    if text.isascii():
        return text, 0
    out: list[str] = []
    hidden = 0
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if _is_tag(ch):
            j = i
            while j < n and _is_tag(text[j]):
                j += 1
            spelled = "".join(chr(ord(c) - 0xE0000) for c in text[i:j] if 0xE0020 <= ord(c) <= 0xE007E)
            flag = i > 0 and text[i - 1] == _BLACK_FLAG and j - i <= _FLAG_TAGS
            if not flag:
                hidden += len(spelled)
                out.append(f" {spelled} " if spelled else "")
            i = j
            continue
        if _selector_byte(ch) is not None:
            j = i
            while j < n and _selector_byte(text[j]) is not None:
                j += 1
            if j - i >= 2:
                decoded = bytes(_selector_byte(c) for c in text[i:j]).decode("utf-8", "replace")
                hidden += len(decoded)
                out.append(f" {decoded} ")
            else:
                out.append(ch)  # one selector, as after an emoji, hides nothing
            i = j
            continue
        if ch in _JOINERS and not _beside_word(text, i):
            out.append(ch)  # joining emoji, as in a family of three, splits no word
            i += 1
            continue
        if ch in _FILLERS or unicodedata.category(ch) == "Cf":
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), hidden


_JOINERS = frozenset("‌‍")


def _beside_word(text: str, i: int) -> bool:
    return (i > 0 and text[i - 1].isalnum()) or (i + 1 < len(text) and text[i + 1].isalnum())


def reveal(text: str) -> str:
    """The text as a model reads it: hidden characters decoded where they spell something, and
    removed where they only break words apart. Unchanged if it has none."""
    return _scan(text)[0]


def hidden_length(text: str) -> int:
    """How many characters the text spells out in tags or selectors, beyond a flag emoji's."""
    return _scan(text)[1]


def reveals(text: str) -> bool:
    """Whether revealing changes this text, so that a verdict saved for it may be out of date."""
    return not text.isascii() and _scan(text)[0] != text
