# Container image for TRACE's vendored demo target (see server.py header
# for provenance/attribution) so it can be run as a sandboxed workload under
# ToolHive instead of just being scanned in-process.
FROM python:3.12-slim
RUN pip install --no-cache-dir "mcp[cli]>=1.12.2,<2"
WORKDIR /app
COPY server.py .
ENTRYPOINT ["python", "server.py"]
