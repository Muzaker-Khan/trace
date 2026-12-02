# TRACE: Tool Risk Analysis, Correlation, and Enforcement

TRACE is a runtime monitor for AI agents that use tools through the Model Context Protocol (MCP). It runs
outside the agent. An MCP gateway sees every tool call, and a small hook on the memory client reports what the
agent stores and recalls. A correlation engine joins these events across sessions, agents and memory. In the
gateway, TRACE holds each outbound send until every earlier event has been judged. It also withholds memory notes
that carry an attack, so a planted instruction does not reach the next prompt.

TRACE is research software. Its design and evaluation, including what it misses and what it assumes, are in the
paper *Attacks That Outlast the Conversation: Detecting and Responding to Multi-Stage Threats to AI Agents*
(under review). The data behind every number in the paper is in
[Muzaker-Khan/trace-artifact](https://github.com/Muzaker-Khan/trace-artifact).

## What is in this repository

| Directory | What it is |
|---|---|
| [`engine/`](engine) | The correlation engine (Python): workers that report facts per session, a correlator that derives attack chains as a monotone fixed point, the inline gate that holds sends and filters recalls, the content detectors (pattern rules, a trained classifier, a local language model as a second opinion), OCSF 1.9 output with MITRE ATLAS techniques, a forward-secure hash-chained audit log, the benchmarks and the tests |
| [`proxy/`](proxy) | The MCP gateway: [ToolHive](https://github.com/stacklok/toolhive) with Cedar policies, plus a control API that quarantines a tool and lifts the quarantine |
| [`scanner/`](scanner) | Static analysis of MCP servers: dangerous capabilities, poisoned tool descriptions, changed tool contracts, vulnerable dependencies. Wraps snyk/agent-scan and cisco mcp-scanner |
| [`pentester/`](pentester) | An active MCP tester: schema-aware payloads, findings confirmed by oracles and out-of-band callbacks, no language model |
| [`detection/`](detection) | Scripted agent sessions through the live gateway, tool-chain rules and intent divergence |
| [`console/`](console) | The web console: a Node.js and TypeScript backend (sign-in, roles, audit trail) and a React frontend for incidents, alerts, findings and response |
| [`docs/`](docs) | [Architecture](docs/ARCHITECTURE.md), the [correctness argument](docs/THEOREM.md), the [engine experiments](docs/EXPERIMENTS.md) and [running across machines](docs/CLUSTER.md) |

The paper evaluates the engine, the memory hook and the gateway's hold-and-withhold path. The scanner, the
pentester and the console work, but are not part of that evaluation.

## Running locally

Requires Docker (on Windows, Docker Desktop with the WSL2 backend), Node 24 or newer, and a Bash shell.

```bash
# 1. PostgreSQL for the console
docker run --name trace-pg -e POSTGRES_USER=trace -e POSTGRES_PASSWORD=trace \
  -e POSTGRES_DB=trace -p 127.0.0.1:5432:5432 -d postgres:16

# 2. Console backend (it also serves the built frontend)
cd console/backend
cp .env.example .env
npm ci
./scripts/migrate.sh          # runs the Prisma migrations in a container
npm run prisma:seed           # creates the first administrator and prints a one-time password
cd ../frontend && npm ci && npm run build
cd ../backend && npm start    # http://127.0.0.1:4100

# 3. Gateway (ToolHive + Cedar) on :9800-9802, control API on :8300, all on loopback
cd ../../proxy && ./start-demo.sh

# 4. Correlation engine: Redis, API on :8400, correlator, 3 workers, gateway audit collector
cd ../engine && ./start-engine.sh 3

# 5. Scanner on :8100 and detection on :8200
cd .. && docker compose up -d --build scanner detection
```

Sign in at http://127.0.0.1:4100 with the administrator the seed created; it must choose a new password first.
`npm run dev` in `console/frontend` serves the console on :5173 with hot reload and passes `/api` to the backend.

The active pentester sends crafted tool calls, so it starts only when asked for:
`docker compose --profile pentest up -d pentester`, with `TRACE_PENTEST_SCOPE` set to the hosts it may test.

## Tests

```bash
cd engine
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt   # Python 3.14
.venv/Scripts/python -m unittest discover -s tests -v
cd .. && PYTHONPATH=. python pentester/tests/test_units.py && PYTHONPATH=. python pentester/tests/test_engine.py
```

`npm test` in `console/backend` runs the API security tests against a running backend: headers, CSRF, sessions,
the permission matrix, hostile input, paging and rate limits. On Linux and macOS the virtual environment's Python
is at `.venv/bin/python`.

## Reproducing the paper

The paper ties its results to a fingerprint of the engine's source: `trace_engine.bench.engine_source_hash()`.
The tag [`v1.0-paper`](https://github.com/Muzaker-Khan/trace/tree/v1.0-paper) holds the code exactly as measured, where the fingerprint is
`230d07b3ec7ed713`. Later commits change only comments, one internal name and the default results folder in those
files, so their fingerprint differs, and the live tests that the paper reports refuse to run on them. To rerun those tests:

```bash
git checkout v1.0-paper
cd engine && .venv/Scripts/python -c "from trace_engine.bench import engine_source_hash; print(engine_source_hash())"
export TRACE_RESULTS_DIR=../results     # at this tag the default results folder is outside the repository
```

The experiment scripts are in [`engine/benchmarks/`](engine/benchmarks). Public benchmarks are downloaded, never
redistributed (see [CREDITS.md](CREDITS.md)). Tests against paid models need your own API keys and spend money;
`engine/benchmarks/run_paid.ps1` checks the keys and the price table before it starts. The recorded verdicts,
transcripts and a checker that recomputes the paper's numbers are in
[trace-artifact](https://github.com/Muzaker-Khan/trace-artifact).

## Security of TRACE itself

- **Sessions**: a random token in an HttpOnly, SameSite=Strict cookie; only its hash is stored. Permissions are
  read from the database on every request, so a role change, a disabled account or a sign-out applies at once.
- **Requests**: every call is declared in one registry with its permission and exact parameter shape; anything
  else is refused. State-changing requests need a custom header and a same-origin check. Rate limits apply per
  address, and sign-in locks after five failures.
- **Browser**: a Content-Security-Policy with no inline script or style, no framing, no cross-origin access.
- **Audit**: sign-ins, every state-changing call and every refused permission are recorded, without passwords.
- **Defaults**: listens on loopback; no built-in password; service ports published on loopback only; containers
  run unprivileged with all capabilities dropped. API keys for language-model providers are stored encrypted.

For production, build the console image with `docker build --pull -t trace-console:1.0 console`, run it behind a
TLS reverse proxy and set `TRACE_TRUST_PROXY`. `/healthz` and `/readyz` are the liveness and readiness probes.

To report a vulnerability in TRACE, see [SECURITY.md](SECURITY.md).

## Limitations

TRACE sees only what passes through its gateway and memory hook: an agent with its own network access can send
around the gateway, and a memory client without the hook hides recalls. It trusts the host's report of what the
user typed. An attacker who names the destination indirectly, or who rewrites a poisoned note in new words, can
get past parts of it. The paper measures each of these.

## License

TRACE is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, run, study,
modify and test it for any noncommercial purpose, including personal use, research, teaching and evaluation by
noncommercial organizations, and share it under the same terms. Commercial use, such as selling TRACE or offering
it as a paid product or service, is not permitted without a separate license from the author. Third-party
components keep their own licenses; see [CREDITS.md](CREDITS.md).
