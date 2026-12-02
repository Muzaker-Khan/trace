"""TRACE correlation engine — the parallel and distributed core of TRACE
(Tool Risk Analysis, Correlation, and Enforcement).

It turns a continuous stream of MCP tool-call telemetry into alerts using the
same detection logic as the rest of TRACE, and runs that work three ways so
the difference can be measured: sequentially, in parallel worker processes on
one machine, and distributed across processes/containers that share nothing
but a Redis Streams broker.

Design and experiments: docs/ARCHITECTURE.md and docs/EXPERIMENTS.md.
"""

__version__ = "0.1.0"
