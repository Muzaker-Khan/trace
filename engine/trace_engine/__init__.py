"""TRACE correlation engine — the parallel & distributed core of TRACE
(Tool Risk Analysis, Correlation, and Enforcement), an MCP SIEM.

It turns a continuous stream of MCP tool-call telemetry into alerts using the
same detection logic as the rest of TRACE, and runs that work three ways so
the difference can be measured: sequentially, in parallel worker processes on
one machine, and distributed across processes/containers that share nothing
but a Redis Streams broker.

Every place the code demonstrates a parallel/distributed-computing concept is
tagged `PDC(<concept>): ...` — `scripts/pdc_evidence.py` collects those tags
into docs/pdc/EVIDENCE.md. Design and experiments: docs/pdc/.
"""

__version__ = "0.1.0"
