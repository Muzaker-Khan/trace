"""How the stream is split, and which worker owns which piece."""

from __future__ import annotations

import hashlib
import math


def stable_hash(key: str) -> int:
    """PDC(partitioning): Python's built-in hash() is salted per process
    (PYTHONHASHSEED), so two workers — or a worker and the router — would
    disagree about where a key lives, and per-key state would silently split.
    A keyed digest gives every process on every host the same answer."""
    return int.from_bytes(hashlib.blake2b(key.encode(), digest_size=8).digest(), "big")


def partition_of(key: str, partitions: int) -> int:
    return stable_hash(key) % partitions


def static_owner(partition: int, workers: int) -> int:
    """PDC(load-balancing): over-partitioning. The stream is cut into P
    logical partitions (P well above the worker count) dealt round-robin to W
    workers, so load evens out across many small pieces, and the same P works
    unchanged for any W — the unit that moves on failure or rescale is the
    partition, never an individual key (Flink's key groups, Kafka partitions)."""
    return partition % workers


def balanced_rendezvous(partitions: int, workers: list[str]) -> dict[int, str]:
    """Partition -> worker for a live worker set, balanced and stable.

    PDC(load-balancing, fault-tolerance): rendezvous (highest-random-weight)
    hashing — every partition ranks every worker by hash(worker, partition)
    and takes its highest-ranked worker — means that when a worker dies,
    essentially only the partitions it owned move. Plain rendezvous can
    load workers unevenly, so each worker is capped at ceil(P/W) partitions
    (bounded-load assignment): a partition whose favourite is full takes its
    next choice. Deterministic, so every worker computes the same map from
    the same membership view with no coordinator.
    """
    if not workers:
        return {}
    cap = math.ceil(partitions / len(workers))
    load = {w: 0 for w in workers}
    owners: dict[int, str] = {}
    for p in range(partitions):
        ranked = sorted(workers, key=lambda w: stable_hash(f"{w}|{p}"), reverse=True)
        for w in ranked:
            if load[w] < cap:
                owners[p] = w
                load[w] += 1
                break
    return owners
