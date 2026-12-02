# Container image for the indirect-injection demo target (see server.py for
# why its tool descriptions are deliberately clean).
FROM python:3.12-slim
RUN pip install --no-cache-dir "mcp[cli]>=1.12.2,<2"
WORKDIR /app
COPY server.py .
ENTRYPOINT ["python", "server.py"]
