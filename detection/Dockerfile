# TRACE detection service: sequence-chain rules and intent-divergence
# scoring, driving scripted sessions through the gateway with the official
# `mcp` Python SDK client.
FROM python:3.12-slim

# The base image is only as fresh as its last rebuild; bring its OS packages
# up to their security updates.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Nothing installs packages at run time, so pip goes, and its bundled
# libraries (and their advisories) with it.
RUN pip uninstall -y setuptools wheel pip 2>/dev/null; rm -rf /usr/local/lib/python3*/site-packages/pip* /usr/local/bin/pip*
COPY . .

# Runs as an unprivileged user: a bug in this service, or in something it
# parses, should not hand out root inside the container.
RUN useradd --system --uid 10001 --create-home --home-dir /home/trace --shell /usr/sbin/nologin trace
USER 10001

EXPOSE 8200
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8200/health', timeout=2).status == 200 else 1)"
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8200"]
