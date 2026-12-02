# TRACE correlation engine.
# Build context is the repository root (not engine/), because the engine runs the
# scanner's and detection service's own detection modules rather than a copy
# of them (see trace_engine/shared.py). They are copied into the same
# relative layout as the repository so the import path is identical.
FROM python:3.14-slim

# The base image is only as fresh as its last rebuild; bring its OS packages
# up to their security updates.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/trace/engine
COPY engine/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Nothing installs packages at run time, so pip goes, and its bundled
# libraries (and their advisories) with it.
RUN pip uninstall -y setuptools wheel pip 2>/dev/null; rm -rf /usr/local/lib/python3*/site-packages/pip* /usr/local/bin/pip*

COPY scanner/heuristics.py scanner/injection_detection.py /srv/trace/scanner/
COPY detection/sequence_rules.py detection/iads.py /srv/trace/detection/
COPY engine/trace_engine ./trace_engine

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TRACE_REDIS_URL=redis://redis:6379/0

# Runs as an unprivileged user: a bug in this service, or in something it
# parses, should not hand out root inside the container.
RUN useradd --system --uid 10001 --create-home --home-dir /home/trace --shell /usr/sbin/nologin trace
USER 10001

EXPOSE 8400
CMD ["python", "-m", "trace_engine", "api", "--host", "0.0.0.0", "--port", "8400"]
