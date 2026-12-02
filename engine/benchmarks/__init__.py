"""Evaluations against other people's data: public benchmarks and real traces.

Converters read downloaded datasets and never run their code. Datasets live under
~/.cache/trace-datasets, each pinned to a revision (see fetch.py), because they are
third-party and some are large. Nothing here is imported by the engine.
"""
