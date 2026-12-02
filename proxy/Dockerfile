# TRACE runtime proxy — wraps stacklok/toolhive (Apache-2.0, see CREDITS.md).
# Runs as a sibling to the Docker host (mounts /var/run/docker.sock) since
# ToolHive itself has no official container image and expects to talk
# directly to a container runtime to sandbox the MCP servers it wraps.
# Also carries a small Python control API (control.py) since this
# container is the only place with both `thv` and docker.sock access.
FROM debian:bookworm-slim

ARG TOOLHIVE_VERSION=0.60.0
# SHA-256 of toolhive_${TOOLHIVE_VERSION}_linux_amd64.tar.gz, from the release's
# checksums file. The build stops if the download is not exactly this file, so
# a tampered or swapped release can't end up holding the Docker socket.
# Update both lines together when changing the version.
ARG TOOLHIVE_SHA256=ade8197b6cb7faf77af7003ae98da3c6afbb352188f0b66e493a118b8108b4dd
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends curl ca-certificates python3 python3-pip && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://github.com/stacklok/toolhive/releases/download/v${TOOLHIVE_VERSION}/toolhive_${TOOLHIVE_VERSION}_linux_amd64.tar.gz" \
    -o /tmp/thv.tar.gz \
    && echo "${TOOLHIVE_SHA256}  /tmp/thv.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/thv.tar.gz -C /usr/local/bin thv \
    && rm /tmp/thv.tar.gz \
    && chmod +x /usr/local/bin/thv

# starlette pinned directly; see engine/requirements.txt for why.
RUN pip install --no-cache-dir --break-system-packages fastapi==0.161.1 starlette==1.10.0 "uvicorn[standard]==0.38.0" pydantic==2.12.4

# This container stays root on purpose: it drives the Docker daemon through
# the mounted socket to sandbox MCP servers, and access to that socket is
# already equivalent to root on the host. What limits it is outside: the
# control API is published on loopback only and needs the control token.
WORKDIR /app
COPY control.py .

EXPOSE 8300
CMD ["uvicorn", "control:app", "--host", "0.0.0.0", "--port", "8300"]
