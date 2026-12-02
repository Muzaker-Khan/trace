"""Tamper-evident telemetry: what an attacker holding the collector can't undo.

Qin et al. (2026) show agents deleting their own traces, and advise logging outside
the agent's control. The gateway already does that, but a log outside the agent's
control isn't proof against someone who later gets at the log. This adds a forward-
secure hash chain in the style of Schneier and Kelsey (1999): each record's tag covers
the previous tag, and the key changes after every record, with the old one destroyed.

So someone who steals the collector's current key can't rewrite anything already
sealed: those keys no longer exist on that machine. The verifier holds the first key
and can derive them all.

What it detects: a changed record, a removed record, reordered records, a record from
another log. What it can't: the most recent records being cut off, since nothing
says more should have followed. Anchors (a sealed head position sent to the correlator
every so often) bound that to what came after the last anchor. And it says nothing
about what happened before a record was sealed: a collector already compromised can
seal whatever it likes.
"""

from __future__ import annotations

import hashlib
import hmac

GENESIS = b"\x00" * 32


def _next_key(key: bytes) -> bytes:
    return hashlib.sha256(b"trace-audit-evolve" + key).digest()


def _tag(key: bytes, log_id: str, seq: int, prev: bytes, record: bytes) -> bytes:
    return hmac.new(key, f"{log_id}|{seq}|".encode() + prev + record, hashlib.sha256).digest()


class ChainWriter:
    """Lives at the collector. It keeps only the current key."""

    def __init__(self, key: bytes, log_id: str):
        self._key = key
        self.log_id = log_id
        self.seq = 0
        self.prev = GENESIS

    def seal(self, record: bytes) -> tuple[int, str]:
        tag = _tag(self._key, self.log_id, self.seq, self.prev, record)
        seq = self.seq
        self.prev = tag
        self.seq += 1
        self._key = _next_key(self._key)  # PDC(fault-tolerance): forward security, the old key is gone
        return seq, tag.hex()

    def anchor(self) -> tuple[int, str]:
        """The head of the chain, to send out of band: how far the log must reach."""
        return self.seq, self.prev.hex()


class ChainVerifier:
    """Held away from the collector, with the first key. Records must be checked in
    sequence order; a problem is reported and the chain then resynchronizes on the
    next record whose tag checks out, so one bad record doesn't hide later ones."""

    def __init__(self, key: bytes, log_id: str):
        self._key = key
        self.log_id = log_id
        self.seq = 0
        self.prev = GENESIS
        self.problems: list[tuple] = []

    def check(self, seq: int, record: bytes, tag_hex: str) -> bool:
        tag = bytes.fromhex(tag_hex)
        if seq < self.seq:
            self.problems.append(("out_of_order", seq))
            return False
        if seq > self.seq:
            self.problems.append(("missing", self.seq, seq - 1))
            # Nothing can check this record's tag against a predecessor we never saw,
            # so it is taken on trust as the new link. Its key can still be derived.
            for _ in range(seq - self.seq):
                self._key = _next_key(self._key)
            self.seq = seq
            self.prev = tag
            self._key = _next_key(self._key)
            self.seq += 1
            return False
        ok = hmac.compare_digest(tag, _tag(self._key, self.log_id, seq, self.prev, record))
        if not ok:
            self.problems.append(("altered", seq))
        self.prev = tag
        self._key = _next_key(self._key)
        self.seq += 1
        return ok

    def check_anchor(self, seq: int, tag_hex: str) -> bool:
        """After the records: did they reach as far as the collector said they would?"""
        if self.seq < seq:
            self.problems.append(("cut_off", self.seq, seq - 1))
            return False
        return self.seq > seq or hmac.compare_digest(self.prev, bytes.fromhex(tag_hex))
