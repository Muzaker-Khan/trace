"""
Autonomous response control API. Runs INSIDE the toolhive-host
container (see start-demo.sh) since that's the one place that already has
both the `thv` binary and docker.sock access; this just gives the rest of
the stack an HTTP way to trigger what would otherwise be a manual `docker
exec ... thv ...` command.

Limitation: a single hardcoded workload name ("demo-target") and a
restart-to-apply model (Cedar authz-config hot-reload isn't confirmed to
work) — a restart drops any
in-flight MCP session, so /quarantine stays only for a tool that has to be
refused at the gateway itself. /block goes to the gate in front of the
gateway (engine/trace_engine/gate_proxy.py): it takes effect on the next
call, with no restart and no session dropped.
"""

import hmac
import json
import os
import re
import subprocess
import threading
import time
import urllib.request

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="TRACE Proxy Control")

AUTHZ_CONFIG_PATH = "/proxy-config/authz-config.runtime.json"
# The tracked baseline policy. Rules in it are never removed by /release —
# rollback undoes TRACE's own responses, not the operator's standing policy.
BASELINE_CONFIG_PATH = "/proxy-config/authz-config.json"
WORKLOAD_NAME = "demo-target"
IMAGE_NAME = "trace-demo-target:dev"

# This API can disable tools and restart workloads, which makes it a
# denial-of-service primitive if left open: anything able to reach it could
# quarantine every tool and take the monitored servers down using TRACE's
# own response machinery. It is therefore authenticated, and fails CLOSED —
# with no token configured every mutating request is refused rather than
# silently allowed, so a misconfigured deployment is inert instead of open.
CONTROL_TOKEN = os.environ.get("TRACE_CONTROL_TOKEN", "").strip()
GATE_URL = os.environ.get("TRACE_GATE_URL", "").strip().rstrip("/")


def require_auth(authorization: str = Header(default="")) -> None:
    if not CONTROL_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="control API unconfigured: TRACE_CONTROL_TOKEN is not set, refusing all privileged requests",
        )
    expected = f"Bearer {CONTROL_TOKEN}"
    # Constant-time compare: a naive == leaks the token a byte at a time to
    # anyone who can measure response timing across many attempts.
    if not hmac.compare_digest(authorization.strip(), expected):
        raise HTTPException(status_code=401, detail="invalid or missing control token")


class QuarantineRequest(BaseModel):
    # Accepts a batch. Quarantining tools one request at a time meant one
    # workload restart per tool, and back-to-back restarts raced each other:
    # the second `thv rm` cancelled the first `thv run`'s container create
    # ("context canceled"), leaving the workload with no container at all.
    # An attack touching several tools would therefore knock the monitored
    # server offline — the response turning into a self-inflicted outage.
    # One policy update, one restart, however many tools.
    tool_names: list[str] | None = None
    tool_name: str | None = None  # kept so single-tool callers still work

    def tools(self) -> list[str]:
        if self.tool_names:
            return self.tool_names
        return [self.tool_name] if self.tool_name else []


# Serializes policy mutations. Even batched, two concurrent callers could
# still interleave rm/run on the same workload and reproduce the same race.
# The policy file and the workload are shared state;
# read-modify-write-restart is a critical section, and this lock is what
# makes it one. (Batching the tools into one restart is the granularity
# fix; the lock is the correctness fix — both were needed.)
_quarantine_lock = threading.Lock()


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["thv", *args], capture_output=True, text=True, timeout=60)


@app.get("/health")
def health():
    """Unauthenticated on purpose — liveness only, leaks nothing. Reports
    whether auth is configured so a misconfiguration is visible rather than
    silent, without revealing the token itself."""
    return {"ok": True, "authConfigured": bool(CONTROL_TOKEN)}


@app.get("/status", dependencies=[Depends(require_auth)])
def status():
    proc = _run(["list", "--all"])
    return {"raw": proc.stdout, "error": proc.stderr if proc.returncode != 0 else None}


@app.post("/quarantine", dependencies=[Depends(require_auth)])
def quarantine(req: QuarantineRequest):
    """Adds Cedar forbid rules for the given tools and restarts the workload
    once so they take effect — real autonomous response, not a log line
    saying we would have blocked it."""
    tools = req.tools()
    if not tools:
        raise HTTPException(status_code=400, detail="no tools given")
    _validate(tools)

    with _quarantine_lock:
        with open(AUTHZ_CONFIG_PATH) as f:
            config = json.load(f)

        policies = config["cedar"]["policies"]
        added, already = [], []
        for tool in tools:
            rule = _forbid_rule(tool)
            if rule in policies:
                already.append(tool)
            else:
                policies.append(rule)
                added.append(tool)

        # Nothing new to enforce: skip the restart entirely rather than
        # taking the workload down to apply a policy it already has.
        if not added:
            return {"ok": True, "alreadyQuarantined": already, "quarantined": [], "restarted": False}

        with open(AUTHZ_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)

        output = _apply_policy_restart()
        return {"ok": True, "quarantined": added, "alreadyQuarantined": already, "restarted": True, "restartOutput": output}


class BlockRequest(BaseModel):
    session: str | None = None
    destination: str | None = None
    tool: str | None = None
    reason: str = "operator"


def _to_gate(path: str, req: BlockRequest) -> dict:
    if not GATE_URL:
        raise HTTPException(status_code=503, detail="TRACE_GATE_URL is not set, so there is no gate to reach")
    body = json.dumps(req.model_dump(exclude_none=True)).encode()
    forwarded = urllib.request.Request(f"{GATE_URL}{path}", data=body, headers={"Authorization": f"Bearer {CONTROL_TOKEN}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(forwarded, timeout=5) as resp:
            return json.loads(resp.read())
    except OSError as e:
        raise HTTPException(status_code=502, detail=f"the gate can't be reached: {e}") from e


@app.post("/block", dependencies=[Depends(require_auth)])
def block(req: BlockRequest):
    """Stops one session, destination or tool at the next call. Nothing restarts."""
    return _to_gate("/trace/block", req)


@app.post("/unblock", dependencies=[Depends(require_auth)])
def unblock(req: BlockRequest):
    return _to_gate("/trace/release", req)


def _validate(tools: list[str]) -> None:
    for tool in tools:
        # Validated before ever reaching the policy file: the name is
        # interpolated into a Cedar rule, so anything outside this character
        # set could break out of the quoted string and rewrite the policy.
        if not re.fullmatch(r"[A-Za-z0-9_\-]+", tool):
            raise HTTPException(status_code=400, detail=f"invalid tool name: {tool!r}")


def _forbid_rule(tool: str) -> str:
    return f'forbid(principal, action == Action::"call_tool", resource == Tool::"{tool}");'


_FORBID_RE = re.compile(r'^forbid\(principal, action == Action::"call_tool", resource == Tool::"([A-Za-z0-9_\-]+)"\);$')


def _quarantined_by_trace() -> tuple[list[str], list[str]]:
    """(tools TRACE quarantined, tools forbidden by the baseline policy)."""
    with open(AUTHZ_CONFIG_PATH) as f:
        runtime = json.load(f)["cedar"]["policies"]
    with open(BASELINE_CONFIG_PATH) as f:
        baseline = json.load(f)["cedar"]["policies"]
    added = [m.group(1) for rule in runtime if rule not in baseline and (m := _FORBID_RE.match(rule))]
    standing = [m.group(1) for rule in baseline if (m := _FORBID_RE.match(rule))]
    return added, standing


@app.get("/quarantined", dependencies=[Depends(require_auth)])
def quarantined():
    added, standing = _quarantined_by_trace()
    return {"quarantined": added, "baselineForbidden": standing}


class ReleaseRequest(BaseModel):
    tool_names: list[str]


@app.post("/release", dependencies=[Depends(require_auth)])
def release(req: ReleaseRequest):
    """Rollback: lifts quarantine rules TRACE added, so a quarantine can
    be undone. Same lock and single restart as
    /quarantine; baseline rules are never touched, and a request that changes
    nothing doesn't restart the workload."""
    _validate(req.tool_names)
    with _quarantine_lock:
        added, _ = _quarantined_by_trace()
        to_release = [t for t in req.tool_names if t in added]
        if not to_release:
            return {"ok": True, "released": [], "notQuarantined": req.tool_names, "restarted": False}
        with open(AUTHZ_CONFIG_PATH) as f:
            config = json.load(f)
        config["cedar"]["policies"] = [r for r in config["cedar"]["policies"] if r not in {_forbid_rule(t) for t in to_release}]
        with open(AUTHZ_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
        output = _apply_policy_restart()
        return {"ok": True, "released": to_release, "notQuarantined": [t for t in req.tool_names if t not in to_release], "restarted": True, "restartOutput": output}


def _apply_policy_restart() -> str:
    rm_proc = _run(["rm", WORKLOAD_NAME])
    run_proc = _run(
        [
            "run",
            "--name",
            WORKLOAD_NAME,
            "--transport",
            "stdio",
            "--proxy-port",
            "9800",
            "--host",
            "0.0.0.0",
            "--isolate-network=false",
            # Audit stays on across quarantine restarts: it is the SIEM's
            # primary, unsampled record of every tool call, and a response
            # action must never silently switch telemetry off.
            "--audit-config",
            "/proxy-config/audit-config.json",
            "--authz-config",
            AUTHZ_CONFIG_PATH,
            IMAGE_NAME,
        ]
    )
    if run_proc.returncode != 0:
        raise HTTPException(status_code=502, detail=f"failed to restart workload: {run_proc.stderr}")
    ready_after = _wait_until_serving()
    return rm_proc.stdout + run_proc.stdout + f"\nserving again after {ready_after:.1f}s"


READY_TIMEOUT_S = 45.0


def _wait_until_serving(port: int = 9800) -> float:
    """`thv run` returns once the container exists, not once the MCP server
    inside it answers. Found end-to-end on 2026-10-31: calls made right after
    a quarantine — including to tools that were never quarantined — failed
    because the workload wasn't serving yet, so "quarantine done" briefly
    meant "gateway down". Response actions now return only after a real MCP
    initialize succeeds through the restarted proxy."""
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "trace-control", "version": "1"}},
        }
    ).encode()
    start = time.monotonic()
    while time.monotonic() - start < READY_TIMEOUT_S:
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=body,
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                if resp.status == 200:
                    return time.monotonic() - start
        except Exception:
            pass
        time.sleep(0.5)
    raise HTTPException(status_code=504, detail=f"workload restarted but not serving after {READY_TIMEOUT_S:.0f}s")
