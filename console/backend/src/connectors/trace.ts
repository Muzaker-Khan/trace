// TRACE — Tool Risk Analysis, Correlation, and Enforcement.
// Everything the console can ask for goes through this file:
//   T — static tool risk analysis: scanner (wraps snyk/agent-scan, see CREDITS.md)
//   C — runtime detection and correlation: detection, engine,
//       and the static->runtime correlation implemented below
//   E — enforcement: proxy (ToolHive + Cedar) through its control API
// Detections are stored as OCSF-shaped McpEvent rows.
//
// Each exported function is one RPC. Its parameters arrive already validated
// against the shape declared for it in registry.ts.

import { Prisma } from "@prisma/client";

import { config } from "../config.ts";
import { announce } from "../lib/bus.ts";
import { before, decodeCursor, page } from "../lib/cursor.ts";
import { badRequest, notFound, upstream } from "../lib/errors.ts";
import { log } from "../lib/log.ts";
import { prisma } from "../lib/prisma.ts";
import type { SessionUser } from "../lib/session.ts";

/** Why a call to one of TRACE's services failed, in words an operator can
 *  act on. Node reports every network failure as "fetch failed" and keeps
 *  the real reason in `cause`. */
function why(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  if (e.name === "TimeoutError" || e.name === "AbortError") return "no answer in time";
  const code = (e.cause as { code?: string } | undefined)?.code;
  if (code === "ECONNREFUSED") return "connection refused (is it running?)";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "host name not found";
  if (code === "ECONNRESET" || code === "UND_ERR_SOCKET") return "connection dropped";
  return code ? `${e.message} (${code})` : e.message;
}

export interface Ctx {
  user: SessionUser;
}

// --- event kinds ------------------------------------------------------------

/** Detections an analyst should look at. */
export const ALERT_KINDS = [
  "Runtime Chain Alert",
  "IADS Score",
  "Correlated Exploitation",
  "Tool Contract Drift",
  "Response Injection",
  "Baseline Deviation",
  "Active Pentest Finding",
] as const;
/** What TRACE or an operator did about them. */
export const RESPONSE_KINDS = ["Autonomous Response", "Operator Response"] as const;
export const TELEMETRY_KINDS = ["Tool Execution"] as const;
export const FINDING_KINDS = ["Vulnerability Finding"] as const;
export const EVENT_KINDS = [...ALERT_KINDS, ...RESPONSE_KINDS, ...TELEMETRY_KINDS, ...FINDING_KINDS] as const;

export const SEVERITIES = ["informational", "low", "medium", "high", "critical"] as const;
const SEVERITY_RANK: Record<string, number> = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

const SCOPES = {
  alerts: ALERT_KINDS,
  response: RESPONSE_KINDS,
  telemetry: TELEMETRY_KINDS,
  findings: FINDING_KINDS,
  all: EVENT_KINDS,
} as const;
export type Scope = keyof typeof SCOPES;

// --- static analysis (scanner) ----------------------------------------------

interface ScanFinding {
  source: string;
  target: string;
  tool_name: string | null;
  category: string;
  severity: string;
  evidence: string;
  score: number | null;
}

interface InventoryTool {
  name: string;
  description: string;
  descriptionHash: string;
}

interface ScanResponse {
  target: string;
  totalFindings: number;
  bySeverity: Record<string, number>;
  findings: ScanFinding[];
  // Tool contracts captured in the same interrogation as the findings above,
  // so drift comparison and findings can never describe different moments.
  inventory?: Record<string, InventoryTool[]>;
}

let cachedScan: { at: number; data: ScanResponse } | null = null;
let scanInFlight: Promise<ScanResponse> | null = null;
const SCAN_CACHE_MS = 30_000;

async function getScan(): Promise<ScanResponse> {
  if (cachedScan && Date.now() - cachedScan.at < SCAN_CACHE_MS) return cachedScan.data;
  // Several panels ask at once when a page opens; they share one scan.
  scanInFlight ??= (async () => {
    try {
      let res: Response;
      try {
        res = await fetch(`${config.trace.scannerUrl}/scan`, { signal: AbortSignal.timeout(60_000) });
      } catch (e) {
        throw upstream(`scanner unreachable: ${why(e)}`);
      }
      if (!res.ok) throw upstream(`scanner returned ${res.status}`);
      const data = (await res.json()) as ScanResponse;
      cachedScan = { at: Date.now(), data };
      await persistFindings(data).catch((e) => log.error("failed to persist scan findings", { err: e }));
      await syncToolContracts(data.inventory).catch((e) => log.error("tool-contract sync failed", { err: e }));
      return data;
    } finally {
      scanInFlight = null;
    }
  })();
  return scanInFlight;
}

/**
 * Rug-pull / tool-mutation detection.
 *
 * An MCP server can change a tool's description at any time after a client
 * has approved it, and agents silently obey the new text — so the contract a
 * tool was approved under is security-relevant state, not just metadata.
 * The scanner is stateless and reports the contract as it is *now*; this is
 * the half that remembers what it was *before*. A changed hash on an
 * already-known tool is the signal, and it is raised at `critical` because
 * by definition it means the approved contract no longer describes what the
 * agent will actually be instructed to do.
 *
 * First sight of a tool is recorded silently as the baseline — alerting on
 * initial discovery would make every fresh deployment look like an attack.
 */
async function syncToolContracts(inventory: Record<string, InventoryTool[]> | undefined): Promise<void> {
  if (!inventory) return;
  const known = await prisma.mcpToolContract.findMany({ where: { mcpServer: { in: Object.keys(inventory) } } });
  const byKey = new Map(known.map((c) => [`${c.mcpServer}\u0000${c.toolName}`, c]));
  const unchanged: string[] = [];
  let drifted = false;

  for (const [mcpServer, tools] of Object.entries(inventory)) {
    for (const tool of tools) {
      const existing = byKey.get(`${mcpServer}\u0000${tool.name}`);
      if (!existing) {
        await prisma.mcpToolContract.create({
          data: { mcpServer, toolName: tool.name, descriptionHash: tool.descriptionHash, description: tool.description },
        });
        continue;
      }
      if (existing.descriptionHash === tool.descriptionHash) {
        unchanged.push(existing.id);
        continue;
      }

      drifted = true;
      await prisma.mcpEvent.create({
        data: {
          ocsfClassUid: 6003,
          activityName: "Tool Contract Drift",
          mcpServer,
          toolName: tool.name,
          severity: "critical",
          raw: {
            tool: tool.name,
            mcpServer,
            previousDescription: existing.description,
            currentDescription: tool.description,
            previousHash: existing.descriptionHash,
            currentHash: tool.descriptionHash,
            approvedAt: existing.firstSeenAt,
            priorChangeCount: existing.changeCount,
            explanation:
              `Tool '${tool.name}' on '${mcpServer}' changed its description after being seen with a ` +
              `different contract — a rug pull. The agent will follow the new text without re-approval, ` +
              `so the behaviour this tool was trusted for is no longer the behaviour it advertises.`,
          } as unknown as object,
        },
      });
      await prisma.mcpToolContract.update({
        where: { id: existing.id },
        data: {
          descriptionHash: tool.descriptionHash,
          description: tool.description,
          lastSeenAt: new Date(),
          changeCount: { increment: 1 },
        },
      });
    }
  }
  if (unchanged.length) {
    await prisma.mcpToolContract.updateMany({ where: { id: { in: unchanged } }, data: { lastSeenAt: new Date() } });
  }
  if (drifted) announce("events");
}

const findingKey = (f: ScanFinding) => [f.source, f.target, f.tool_name ?? "", f.category, f.severity, f.evidence].join("\u0000");

// A finding is stored the first time it is seen, so findings survive scanner
// and backend restarts and the correlation step has history to join against.
// The same finding reported by a later scan is not stored again: a scan runs
// every time the cache expires, and one row per scan would bury the table.
async function persistFindings(data: ScanResponse): Promise<void> {
  if (data.findings.length === 0) return;
  const targets = [...new Set(data.findings.map((f) => f.target))];
  const stored = await prisma.mcpEvent.findMany({
    where: { activityName: "Vulnerability Finding", mcpServer: { in: targets } },
    select: { raw: true },
  });
  const seen = new Set(stored.map((e) => findingKey(e.raw as unknown as ScanFinding)));
  const fresh = data.findings.filter((f) => {
    const k = findingKey(f);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  if (fresh.length === 0) return;
  await prisma.mcpEvent.createMany({
    data: fresh.map((f) => ({
      ocsfClassUid: 6003,
      activityName: "Vulnerability Finding",
      mcpServer: f.target,
      toolName: f.tool_name,
      severity: f.severity,
      raw: f as unknown as object,
    })),
  });
}

export async function listFindings() {
  const scan = await getScan();
  const findings = [...scan.findings].sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
  return { findings, bySeverity: scan.bySeverity, scannedAt: new Date(cachedScan?.at ?? Date.now()).toISOString() };
}

/** Every tool TRACE has fingerprinted, and how often its description changed. */
export async function listToolContracts() {
  const contracts = await prisma.mcpToolContract.findMany({ orderBy: [{ changeCount: "desc" }, { mcpServer: "asc" }, { toolName: "asc" }], take: 500 });
  return { contracts };
}

// --- service health ---------------------------------------------------------

interface GatewayStatus {
  reachable: boolean;
  serverName: string | null;
  error: string | null;
}

let cachedGateway: { at: number; data: GatewayStatus } | null = null;

// A full MCP `initialize` handshake against the gateway, not just a TCP ping,
// so it proves the sandboxed workload and the policy layer are alive end to end.
async function getGatewayStatus(): Promise<GatewayStatus> {
  if (cachedGateway && Date.now() - cachedGateway.at < 10_000) return cachedGateway.data;
  let data: GatewayStatus;
  try {
    const res = await fetch(config.trace.gatewayUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "trace-backend", version: "1.0" } },
      }),
      signal: AbortSignal.timeout(3000),
    });
    const text = await res.text();
    const jsonLine = text.split("\n").find((l) => l.startsWith("data:"))?.slice(5).trim() ?? text;
    const parsed = JSON.parse(jsonLine);
    data = { reachable: true, serverName: parsed?.result?.serverInfo?.name ?? null, error: null };
  } catch (e) {
    data = { reachable: false, serverName: null, error: why(e) };
  }
  cachedGateway = { at: Date.now(), data };
  return data;
}

async function probe(name: string, role: string, url: string): Promise<{ name: string; role: string; ok: boolean; ms: number; detail: string | null }> {
  const started = performance.now();
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(2500) });
    return { name, role, ok: res.ok, ms: Math.round(performance.now() - started), detail: res.ok ? null : `HTTP ${res.status}` };
  } catch (e) {
    return { name, role, ok: false, ms: Math.round(performance.now() - started), detail: why(e) };
  }
}

/** Is each part of TRACE answering, and how fast. */
export async function getServiceHealth() {
  const dbStarted = performance.now();
  const [database, gateway, ...services] = await Promise.all([
    prisma.$queryRaw`SELECT 1`.then(
      () => ({ ok: true, detail: null as string | null }),
      (e: unknown) => ({ ok: false, detail: e instanceof Error ? e.message : String(e) })
    ),
    getGatewayStatus(),
    probe("Scanner", "Static analysis of MCP servers and tool fingerprints", `${config.trace.scannerUrl}/health`),
    probe("Detection", "Chain rules, intent divergence, response inspection", `${config.trace.detectionUrl}/health`),
    probe("Correlation engine", "Cross-session and cross-agent correlation", `${config.trace.engineUrl}/health`),
    probe("Gateway control", "Quarantine, release and blocks", `${config.trace.proxyControlUrl}/health`),
  ]);
  return {
    checkedAt: new Date().toISOString(),
    services: [
      { name: "Database", role: "Events, incidents, users and the audit trail", ok: database.ok, ms: Math.round(performance.now() - dbStarted), detail: database.detail },
      { name: "MCP gateway", role: gateway.serverName ? `Enforcing policy in front of ${gateway.serverName}` : "Policy enforcement in front of MCP servers", ok: gateway.reachable, ms: 0, detail: gateway.error },
      ...services,
    ],
    controlTokenConfigured: Boolean(config.trace.controlToken),
  };
}

// --- overview ---------------------------------------------------------------

function riskPosture(bySeverity: Record<string, number>): string {
  for (const s of ["critical", "high", "medium", "low"]) if (bySeverity[s]) return s;
  return "clean";
}

export async function getOverview() {
  const dayAgo = new Date(Date.now() - 24 * 3_600_000);
  const weekAgo = new Date(Date.now() - 7 * 24 * 3_600_000);
  const alertKinds = [...ALERT_KINDS];

  const [gateway, engine, scan, alerts24h, incidentsByStatus, openBySeverity, topTools, topKinds, toolsFingerprinted, driftedTools, quarantine] = await Promise.all([
    getGatewayStatus(),
    engineSummary(),
    getScan().then(
      (s) => ({ ok: true as const, total: s.totalFindings, bySeverity: s.bySeverity }),
      (e: unknown) => ({ ok: false as const, error: e instanceof Error ? e.message : String(e) })
    ),
    prisma.mcpEvent.groupBy({ by: ["severity"], where: { activityName: { in: alertKinds }, createdAt: { gte: dayAgo } }, _count: { _all: true } }),
    prisma.incident.groupBy({ by: ["status"], _count: { _all: true } }),
    prisma.incident.groupBy({ by: ["severity"], where: { status: { in: ["open", "acknowledged"] } }, _count: { _all: true } }),
    prisma.mcpEvent.groupBy({
      by: ["toolName"],
      where: { activityName: { in: alertKinds }, createdAt: { gte: weekAgo }, toolName: { not: null } },
      _count: { _all: true },
      orderBy: { _count: { toolName: "desc" } },
      take: 6,
    }),
    prisma.mcpEvent.groupBy({
      by: ["activityName"],
      where: { activityName: { in: alertKinds }, createdAt: { gte: weekAgo } },
      _count: { _all: true },
      orderBy: { _count: { activityName: "desc" } },
    }),
    prisma.mcpToolContract.count(),
    prisma.mcpToolContract.count({ where: { changeCount: { gt: 0 } } }),
    listQuarantinedTools(),
  ]);

  const count = (rows: Array<{ _count: { _all: number } }>) => rows.reduce((n, r) => n + r._count._all, 0);
  const openIncidents = incidentsByStatus.filter((r) => r.status === "open" || r.status === "acknowledged");

  return {
    riskPosture: scan.ok ? riskPosture(scan.bySeverity) : "unknown",
    findings: scan.ok ? { total: scan.total, bySeverity: scan.bySeverity } : null,
    scannerError: scan.ok ? null : scan.error,
    alerts24h: { total: count(alerts24h), bySeverity: Object.fromEntries(alerts24h.map((r) => [r.severity, r._count._all])) },
    incidents: {
      open: count(openIncidents),
      byStatus: Object.fromEntries(incidentsByStatus.map((r) => [r.status, r._count._all])),
      openBySeverity: Object.fromEntries(openBySeverity.map((r) => [r.severity, r._count._all])),
    },
    topTools: topTools.map((r) => ({ name: r.toolName as string, count: r._count._all })),
    topKinds: topKinds.map((r) => ({ name: r.activityName, count: r._count._all })),
    tools: { fingerprinted: toolsFingerprinted, drifted: driftedTools },
    quarantined: quarantine.reachable ? quarantine.quarantined.length : null,
    gateway,
    engine,
  };
}

/** Alerts per hour (or per day for ranges over two days), by severity. */
export async function getAlertTrend(p: { hours: number }) {
  const unit = p.hours > 48 ? "day" : "hour";
  const step = unit === "day" ? 24 * 3_600_000 : 3_600_000;
  const now = Date.now();
  const end = Math.floor(now / step) * step;
  const start = end - (Math.ceil(p.hours / (unit === "day" ? 24 : 1)) - 1) * step;

  // The columns hold UTC without a zone, and extract(epoch ...) of such a value
  // is its UTC instant, so the bucket comes back as a plain number and no
  // driver or session time-zone setting can shift it.
  const rows = await prisma.$queryRaw<Array<{ bucket: number; severity: string; n: number }>>`
    SELECT extract(epoch FROM date_trunc(${unit}::text, "createdAt"))::float8 AS bucket, severity, count(*)::int AS n
    FROM "McpEvent"
    WHERE "createdAt" >= ${new Date(start)} AND "activityName" IN (${Prisma.join([...ALERT_KINDS])})
    GROUP BY 1, 2
    ORDER BY 1`;

  const buckets = new Map<number, Record<string, number>>();
  for (let t = start; t <= end; t += step) buckets.set(t, {});
  for (const r of rows) {
    const slot = buckets.get(Math.round(r.bucket * 1000));
    if (slot) slot[r.severity] = (slot[r.severity] ?? 0) + r.n;
  }
  return { unit, buckets: [...buckets.entries()].map(([t, bySeverity]) => ({ t: new Date(t).toISOString(), bySeverity })) };
}

// --- events (alerts, responses, telemetry) ----------------------------------

function summarize(activityName: string, raw: unknown): string {
  const r = (raw ?? {}) as Record<string, unknown>;
  const pick = (...keys: string[]) => keys.map((k) => r[k]).find((v): v is string => typeof v === "string" && v.length > 0);
  let text: string | undefined;
  if (activityName === "Runtime Chain Alert") text = [pick("name"), pick("firstTool") && `${r.firstTool} → ${r.secondTool}`].filter(Boolean).join(": ");
  else if (activityName === "Baseline Deviation" && Array.isArray(r.deviations)) text = (r.deviations as unknown[]).map(String).join("; ");
  else if (activityName === "Autonomous Response" || activityName === "Operator Response") text = [pick("action")?.replaceAll("_", " "), pick("detail", "reason"), pick("operator") && `by ${r.operator}`].filter(Boolean).join(" — ");
  else if (activityName === "Tool Execution") text = r.ok === false ? `failed: ${pick("error") ?? "error"}` : "ok";
  text ||= pick("explanation", "reason", "evidence", "name", "detail");
  return (text ?? "").slice(0, 240);
}

export interface EventQuery {
  cursor?: string;
  limit?: number;
  scope?: Scope;
  kinds?: string[];
  severities?: string[];
  q?: string;
  since?: Date;
  until?: Date;
}

export async function listEvents(p: EventQuery) {
  const limit = p.limit ?? 50;
  const scopeKinds: readonly string[] = SCOPES[p.scope ?? "alerts"];
  const kinds = p.kinds?.length ? p.kinds.filter((k) => scopeKinds.includes(k)) : [...scopeKinds];

  const filter: Prisma.McpEventWhereInput = {
    activityName: { in: kinds },
    ...(p.severities?.length ? { severity: { in: p.severities } } : {}),
    ...(p.since || p.until ? { createdAt: { ...(p.since ? { gte: p.since } : {}), ...(p.until ? { lte: p.until } : {}) } } : {}),
    ...(p.q
      ? {
          OR: [
            { toolName: { contains: p.q, mode: "insensitive" } },
            { mcpServer: { contains: p.q, mode: "insensitive" } },
            { activityName: { contains: p.q, mode: "insensitive" } },
          ],
        }
      : {}),
  };

  const rows = await prisma.mcpEvent.findMany({
    where: { AND: [filter, before("createdAt", decodeCursor(p.cursor))] },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: limit + 1,
  });
  const { items, nextCursor } = page(rows, limit, (r) => r.createdAt);

  return {
    items: items.map((e) => ({
      id: e.id,
      occurredAt: e.occurredAt,
      activityName: e.activityName,
      mcpServer: e.mcpServer,
      toolName: e.toolName,
      severity: e.severity,
      summary: summarize(e.activityName, e.raw),
    })),
    nextCursor,
    // Counted once, with the first page; later pages don't need it again.
    total: p.cursor ? null : await prisma.mcpEvent.count({ where: filter }),
  };
}

/** One event in full, with what else happened on that server around it. */
export async function getEvent(p: { id: string }) {
  const event = await prisma.mcpEvent.findUnique({ where: { id: p.id } });
  if (!event) throw notFound("no such event");
  const windowMs = 5 * 60_000;
  const around = await prisma.mcpEvent.findMany({
    where: {
      id: { not: event.id },
      mcpServer: event.mcpServer,
      createdAt: { gte: new Date(event.createdAt.getTime() - windowMs), lte: new Date(event.createdAt.getTime() + windowMs) },
    },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    take: 60,
  });
  return {
    event: { ...event, summary: summarize(event.activityName, event.raw) },
    around: around.map((e) => ({
      id: e.id,
      occurredAt: e.occurredAt,
      activityName: e.activityName,
      toolName: e.toolName,
      severity: e.severity,
      summary: summarize(e.activityName, e.raw),
    })),
  };
}

// --- runtime detection (scenarios through the live gateway) -----------------

interface ChainAlert {
  name: string;
  severity: string;
  firstTool: string;
  secondTool: string;
  evidence: string;
}

interface ResponseInjection {
  toolName: string;
  severity: string;
  confidence: number;
  categories: string[];
  reason: string;
  excerpt: string;
}

interface SimulationResult {
  scenario: string;
  description: string;
  /** The server the session actually ran against, as the detection service
   *  reports it — never assumed, so findings aren't misattributed. */
  mcpServer?: string;
  calls: Array<{ tool: string; arguments: Record<string, unknown>; ok: boolean; error: string | null }>;
  chainAlerts: ChainAlert[];
  responseInjections?: ResponseInjection[];
  iads: {
    score: number;
    severity: string;
    expectedTools: string[];
    actualTools: string[];
    divergentTools: string[];
    explanation: string;
  };
}

// The most recent run, so the Investigate page can show it again after a
// reload. Everything a run finds is also stored as events; this is only the
// run's own shape (its call list in order), kept until the next run.
let lastRun: { at: string; by: string; result: SimulationResult & { baselineDeviations: string[] } } | null = null;

export async function listScenarios() {
  let res: Response;
  try {
    res = await fetch(`${config.trace.detectionUrl}/scenarios`, { signal: AbortSignal.timeout(5000) });
  } catch (e) {
    throw upstream(`detection service unreachable: ${why(e)}`);
  }
  if (!res.ok) throw upstream(`detection service returned ${res.status}`);
  return { scenarios: (await res.json()) as Record<string, string> };
}

export async function getLastRun() {
  return { run: lastRun };
}

// Runs a scripted agent session through the real gateway (not a mock) and
// scores it with the chain rules and the Intent-vs-Action Divergence Score.
export async function runScenario(p: { name: string }, ctx: Ctx) {
  let res: Response;
  try {
    res = await fetch(`${config.trace.detectionUrl}/simulate/${encodeURIComponent(p.name)}`, {
      method: "POST",
      signal: AbortSignal.timeout(120_000),
    });
  } catch (e) {
    throw upstream(`detection service unreachable: ${why(e)}`);
  }
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw upstream(`detection service returned ${res.status}: ${body.slice(0, 300)}`);
  }
  const result = (await res.json()) as SimulationResult;
  const mcpServer = result.mcpServer ?? "unknown";

  await prisma.mcpEvent
    .createMany({
      data: result.chainAlerts.map((a) => ({
        ocsfClassUid: 6003,
        activityName: "Runtime Chain Alert",
        mcpServer,
        toolName: a.secondTool,
        severity: a.severity,
        raw: { ...a, scenario: p.name } as unknown as object,
      })),
    })
    .catch((e) => log.error("failed to persist chain alerts", { err: e }));

  // The individual tool calls are the primary telemetry — every higher layer
  // (chains, IADS, correlation, baselines) is derived from them, so they are
  // stored in their own right. OCSF calls this API Activity.
  const baselineDeviations = await recordToolExecutions(result).catch((e) => {
    log.error("failed to record tool executions", { err: e });
    return [] as string[];
  });

  // Indirect prompt injection found in tool *responses*. Its own activity
  // type: a poisoned response is an attack on the agent's reasoning, not a
  // bad tool sequence, and the two want different responses from an analyst.
  if (result.responseInjections?.length) {
    await prisma.mcpEvent
      .createMany({
        data: result.responseInjections.map((r) => ({
          ocsfClassUid: 6003,
          activityName: "Response Injection",
          mcpServer,
          toolName: r.toolName,
          severity: r.severity,
          raw: { ...r, scenario: p.name } as unknown as object,
        })),
      })
      .catch((e) => log.error("failed to persist response injections", { err: e }));
  }

  await correlateWithStaticFindings(result).catch((e) => log.error("correlation failed", { err: e }));

  if (result.iads.score > 0) {
    await prisma.mcpEvent
      .create({
        data: {
          ocsfClassUid: 6003,
          activityName: "IADS Score",
          mcpServer,
          toolName: null,
          severity: result.iads.severity,
          raw: { ...result.iads, scenario: p.name } as unknown as object,
        },
      })
      .catch((e) => log.error("failed to persist IADS event", { err: e }));
  }

  lastRun = { at: new Date().toISOString(), by: ctx.user.email, result: { ...result, baselineDeviations } };
  announce("events");
  announce("response");
  return lastRun.result;
}

/**
 * Records each observed tool call, and compares the session against what has
 * been seen before.
 *
 * The baseline is deliberately modest about what it claims. With limited
 * history, "this tool has never run here before" and "this A→B transition is
 * new" are statements we can stand behind; a statistical rate model fitted to
 * a handful of sessions would look more sophisticated and mean less. Both are
 * emitted at `low` — they are context for an analyst, not accusations, and
 * the first observation of anything is by definition new.
 */
async function recordToolExecutions(result: SimulationResult): Promise<string[]> {
  const mcpServer = result.mcpServer ?? "unknown";
  const notes: string[] = [];

  // What was known *before* this session — asked first, so the session's own
  // calls don't count as their own precedent. Grouped in the database: the
  // history grows without bound and only its distinct pairs matter.
  const prior = await prisma.$queryRaw<Array<{ tool: string | null; prev: string | null }>>`
    SELECT DISTINCT "toolName" AS tool, raw->>'previousTool' AS prev
    FROM "McpEvent" WHERE "activityName" = 'Tool Execution' AND "mcpServer" = ${mcpServer}`;
  const seenTools = new Set(prior.map((r) => r.tool).filter((t): t is string => Boolean(t)));
  const seenTransitions = new Set(prior.filter((r) => r.prev && r.tool).map((r) => `${r.prev}->${r.tool}`));
  const isLearning = prior.length === 0;

  let previousTool: string | null = null;
  const rows: Prisma.McpEventCreateManyInput[] = [];
  for (const call of result.calls) {
    const transition = previousTool ? `${previousTool}->${call.tool}` : null;
    if (!isLearning && !seenTools.has(call.tool)) notes.push(`first observed use of '${call.tool}' on ${mcpServer}`);
    if (!isLearning && transition && !seenTransitions.has(transition)) notes.push(`new tool transition ${transition}`);
    rows.push({
      ocsfClassUid: 6003,
      activityName: "Tool Execution",
      mcpServer,
      toolName: call.tool,
      severity: "informational",
      raw: { tool: call.tool, arguments: call.arguments, ok: call.ok, error: call.error, previousTool, scenario: result.scenario } as unknown as object,
    });
    seenTools.add(call.tool);
    if (transition) seenTransitions.add(transition);
    previousTool = call.tool;
  }
  // One at a time, in order: rows written together would share a timestamp
  // and the timeline would lose the order the calls were made in.
  for (const row of rows) await prisma.mcpEvent.create({ data: row });

  if (notes.length > 0) {
    await prisma.mcpEvent.create({
      data: {
        ocsfClassUid: 6003,
        activityName: "Baseline Deviation",
        mcpServer,
        toolName: null,
        severity: "low",
        raw: {
          scenario: result.scenario,
          deviations: notes,
          priorObservations: prior.length,
          explanation:
            "Behaviour not seen in this server's history. Novelty alone is not an attack — it is " +
            "context to weigh alongside the chain and IADS findings for this session.",
        } as unknown as object,
      },
    });
  }
  return notes;
}

// A static finding says "this tool looks dangerous". This checks whether that
// same tool was *actually invoked* in a runtime chain alert during this
// session, and if so raises a distinct, higher-confidence "Correlated
// Exploitation" event — the difference between theoretical risk and confirmed
// live exploitation.
async function correlateWithStaticFindings(result: SimulationResult): Promise<void> {
  const involvedTools = new Set(result.chainAlerts.flatMap((a) => [a.firstTool, a.secondTool]));
  if (involvedTools.size === 0) return;

  const staticFindings = await prisma.mcpEvent.findMany({
    where: { activityName: "Vulnerability Finding", toolName: { in: [...involvedTools] } },
    orderBy: { createdAt: "desc" },
    distinct: ["toolName"],
  });

  const toQuarantine = new Map<string, string>(); // tool -> triggering chain
  for (const finding of staticFindings) {
    if (!finding.toolName) continue;
    const matchingAlert = result.chainAlerts.find((a) => a.firstTool === finding.toolName || a.secondTool === finding.toolName);
    if (!matchingAlert) continue;

    await prisma.mcpEvent.create({
      data: {
        ocsfClassUid: 6003,
        activityName: "Correlated Exploitation",
        mcpServer: result.mcpServer ?? "unknown",
        toolName: finding.toolName,
        severity: "critical",
        raw: {
          scenario: result.scenario,
          tool: finding.toolName,
          staticFinding: finding.raw,
          runtimeChainAlert: matchingAlert,
          explanation: `Tool '${finding.toolName}' was flagged as a risk by the static scan AND was invoked as part of a live '${matchingAlert.name}' chain during this session — confirmed exploitation, not theoretical risk.`,
        } as unknown as object,
      },
    });
    toQuarantine.set(finding.toolName, matchingAlert.name);
  }

  // Quarantine every confirmed tool in ONE call. Doing it per tool meant one
  // workload restart each, and back-to-back restarts raced and left the
  // monitored server with no container at all. Batching keeps the response
  // from becoming an outage.
  if (toQuarantine.size > 0) {
    await quarantine([...toQuarantine.keys()], `chain: ${[...new Set(toQuarantine.values())].join(", ")}`, result.mcpServer ?? "unknown", null);
  }
}

// --- enforcement ------------------------------------------------------------

async function controlFetch(path: string, init: RequestInit = {}): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(`${config.trace.proxyControlUrl}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${config.trace.controlToken}` },
      // A policy change restarts the workload once, and that takes a while —
      // generous enough not to abandon a change that is succeeding.
      signal: AbortSignal.timeout(60_000),
    });
  } catch (e) {
    throw upstream(`gateway control unreachable: ${why(e)}`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = (body as { detail?: unknown }).detail;
    throw upstream(`gateway control returned ${res.status}${detail ? `: ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : ""}`);
  }
  return body;
}

// Adds Cedar forbid rules for the tools and restarts the workload once, so the
// *next* call to any of them is refused at the gateway. Used both by
// autonomous response (operator = null) and by an operator's own decision.
// Never throws: response is best-effort on top of detection, and a failure is
// itself recorded as an event.
async function quarantine(toolNames: string[], triggeredBy: string, mcpServer: string | null, operator: string | null) {
  let outcome: { ok: boolean; detail: string; quarantined: string[] };
  try {
    const body = (await controlFetch("/quarantine", { method: "POST", body: JSON.stringify({ tool_names: toolNames }) })) as {
      quarantined?: string[];
      alreadyQuarantined?: string[];
      restarted?: boolean;
    };
    outcome = {
      ok: true,
      quarantined: body.quarantined ?? [],
      detail:
        `quarantined: [${(body.quarantined ?? []).join(", ")}]` +
        (body.alreadyQuarantined?.length ? `; already: [${body.alreadyQuarantined.join(", ")}]` : "") +
        `; workload restarted: ${body.restarted ?? false}`,
    };
  } catch (e) {
    outcome = { ok: false, quarantined: [], detail: e instanceof Error ? e.message : String(e) };
  }

  // One event per tool so the stream reads per tool, even though the
  // enforcement happened as a single batched action.
  await prisma.mcpEvent
    .createMany({
      data: toolNames.map((toolName) => ({
        ocsfClassUid: 6003,
        activityName: operator ? "Operator Response" : "Autonomous Response",
        mcpServer,
        toolName,
        severity: outcome.ok ? "informational" : "medium",
        raw: { action: "quarantine_tool", tool: toolName, batch: toolNames, triggeredBy, operator, succeeded: outcome.ok, detail: outcome.detail } as unknown as object,
      })),
    })
    .catch((e) => log.error("failed to persist response event", { err: e }));
  announce("response");
  announce("events");
  return outcome;
}

export async function listQuarantinedTools() {
  try {
    const body = (await controlFetch("/quarantined")) as { quarantined?: string[]; baselineForbidden?: string[] };
    return { reachable: true, quarantined: body.quarantined ?? [], baselineForbidden: body.baselineForbidden ?? [], error: null as string | null };
  } catch (e) {
    return { reachable: false, quarantined: [] as string[], baselineForbidden: [] as string[], error: e instanceof Error ? e.message : String(e) };
  }
}

export async function quarantineTools(p: { tools: string[]; reason: string }, ctx: Ctx) {
  const outcome = await quarantine(p.tools, `operator: ${p.reason}`, null, ctx.user.email);
  if (!outcome.ok) throw upstream(outcome.detail);
  return { quarantined: outcome.quarantined, detail: outcome.detail };
}

// Rollback: lifts quarantine rules TRACE added. The operator's baseline
// policy is never touched.
export async function releaseQuarantine(p: { tools: string[] }, ctx: Ctx) {
  const result = (await controlFetch("/release", { method: "POST", body: JSON.stringify({ tool_names: p.tools }) })) as {
    released?: string[];
    restarted?: boolean;
  };
  await prisma.mcpEvent.createMany({
    data: (result.released ?? []).map((toolName) => ({
      ocsfClassUid: 6003,
      activityName: "Operator Response",
      mcpServer: null,
      toolName,
      severity: "informational",
      raw: { action: "release_quarantine", tool: toolName, batch: p.tools, operator: ctx.user.email, restarted: result.restarted ?? false } as unknown as object,
    })),
  });
  announce("response");
  announce("events");
  return { released: result.released ?? [], restarted: result.restarted ?? false };
}

// Blocks at the inline gate take effect on the next call and restart nothing.
// The gate keeps them in memory and has no call to list them, so the list the
// console shows is rebuilt from the block and release events recorded here —
// it is "what was ordered from this console", and says so.
export type BlockKind = "session" | "destination" | "tool";

export async function gateBlock(p: { kind: BlockKind; value: string; reason: string }, ctx: Ctx) {
  await controlFetch("/block", { method: "POST", body: JSON.stringify({ [p.kind]: p.value, reason: `${ctx.user.email}: ${p.reason}` }) });
  await recordGate("gate_block", p.kind, p.value, p.reason, ctx);
  return { ok: true };
}

export async function gateRelease(p: { kind: BlockKind; value: string }, ctx: Ctx) {
  await controlFetch("/unblock", { method: "POST", body: JSON.stringify({ [p.kind]: p.value }) });
  await recordGate("gate_release", p.kind, p.value, null, ctx);
  return { ok: true };
}

async function recordGate(action: "gate_block" | "gate_release", kind: BlockKind, value: string, reason: string | null, ctx: Ctx) {
  await prisma.mcpEvent.create({
    data: {
      ocsfClassUid: 6003,
      activityName: "Operator Response",
      mcpServer: null,
      toolName: kind === "tool" ? value : null,
      severity: "informational",
      raw: { action, kind, value, reason, operator: ctx.user.email } as unknown as object,
    },
  });
  announce("response");
  announce("events");
}

export async function listGateBlocks() {
  const events = await prisma.mcpEvent.findMany({
    where: { activityName: "Operator Response", raw: { path: ["action"], string_starts_with: "gate_" } },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    take: 2000,
  });
  const active = new Map<string, { kind: string; value: string; reason: string | null; operator: string | null; at: Date }>();
  for (const e of events) {
    const r = e.raw as { action?: string; kind?: string; value?: string; reason?: string | null; operator?: string | null };
    if (!r.kind || !r.value) continue;
    const key = `${r.kind}\u0000${r.value}`;
    if (r.action === "gate_block") active.set(key, { kind: r.kind, value: r.value, reason: r.reason ?? null, operator: r.operator ?? null, at: e.createdAt });
    else active.delete(key);
  }
  return { blocks: [...active.values()].reverse() };
}

// --- correlation engine (engine) -----------------------------------
// Reads go to the engine's open endpoints; every state-changing call carries
// the shared control token, which the engine checks in constant time.

async function engineFetch(path: string, init: RequestInit = {}, timeoutMs = 4000): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(`${config.trace.engineUrl}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init.method && init.method !== "GET" ? { Authorization: `Bearer ${config.trace.controlToken}` } : {}),
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw upstream(`engine unreachable: ${why(e)}`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = (body as { detail?: unknown }).detail;
    throw upstream(`engine returned ${res.status}${detail ? `: ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : ""}`);
  }
  return body;
}

interface EngineStatus {
  redis: boolean;
  error?: string;
  workers: Array<{ alive: boolean }>;
  correlator?: { alerts_published?: number } | null;
  router?: { running: boolean; rate: number };
}

async function engineSummary() {
  try {
    const s = (await engineFetch("/status", {}, 1500)) as EngineStatus;
    return {
      reachable: s.redis,
      workersAlive: s.workers.filter((w) => w.alive).length,
      alertsPublished: s.correlator?.alerts_published ?? 0,
      liveTraffic: s.router?.running ?? false,
      error: s.redis ? null : (s.error ?? "broker unavailable"),
    };
  } catch (e) {
    return { reachable: false, workersAlive: 0, alertsPublished: 0, liveTraffic: false, error: e instanceof Error ? e.message : String(e) };
  }
}

export async function getEngineStatus() {
  try {
    const s = (await engineFetch("/status")) as { redis?: boolean; error?: string };
    return { ...s, reachable: Boolean(s.redis) };
  } catch (e) {
    return { reachable: false, error: e instanceof Error ? e.message : String(e) };
  }
}

export async function listEngineAlerts(p: { limit?: number }) {
  return engineFetch(`/live/alerts?limit=${p.limit ?? 50}`);
}

export async function getBenchmarkResults() {
  return engineFetch("/bench/results", {}, 8000);
}

export async function getBenchmarkStatus() {
  return engineFetch("/bench/status");
}

export async function startLiveStream(p: { rate: number }) {
  return engineFetch("/live/start", { method: "POST", body: JSON.stringify({ rate: p.rate }) });
}

export async function stopLiveStream() {
  return engineFetch("/live/stop", { method: "POST" });
}

// Fault injection: makes one engine worker crash (no cleanup) so the takeover
// of its partitions can be watched. Admin only.
export async function killEngineWorker(p: { worker?: string }) {
  return engineFetch("/live/kill-worker", { method: "POST", body: JSON.stringify({ worker: p.worker ?? null }) });
}

export async function runBenchmark(p: { preset: string }) {
  return engineFetch("/bench/run", { method: "POST", body: JSON.stringify({ preset: p.preset, experiments: null }) });
}

// --- incidents --------------------------------------------------------------
// Raw alerts say "what happened"; an incident says "what is going on, who owns
// it, is it handled". Engine alerts from real traffic are grouped by their
// correlation key into one incident each. Generated load-test traffic
// (agent-NNNN agents, L<epoch>- sessions) is never stored — it would bury the
// real incidents.

interface EngineAlertWire {
  id: string;
  rule: string;
  sev: string;
  key: string;
  ts: number;
  e?: string[];
  o?: string;
  d: Record<string, unknown> & { atlas?: string[]; agent?: string; writer_agent?: string; reader_agent?: string; server?: string };
}

function isGenerated(a: EngineAlertWire): boolean {
  const agents = [a.d.agent, a.d.writer_agent, a.d.reader_agent].filter((x): x is string => typeof x === "string");
  return /^L\d+-/.test(a.key) || /^agent-\d+$/.test(a.key) || agents.some((x) => /^agent-\d+$/.test(x));
}

async function syncEngineIncidents(): Promise<boolean> {
  const { alerts } = (await engineFetch("/live/alerts?limit=500", {}, 4000)) as { alerts: EngineAlertWire[] };
  const groups = new Map<string, EngineAlertWire[]>();
  for (const a of alerts) {
    if (isGenerated(a)) continue;
    groups.set(a.key, [...(groups.get(a.key) ?? []), a]);
  }
  if (groups.size === 0) return false;

  const existingRows = await prisma.incident.findMany({ where: { sourceKey: { in: [...groups.keys()].map((k) => `engine:${k}`) } } });
  const existingByKey = new Map(existingRows.map((i) => [i.sourceKey, i]));
  let changed = false;

  for (const [key, group] of groups) {
    const sourceKey = `engine:${key}`;
    const existing = existingByKey.get(sourceKey);
    const known = new Set(existing?.eventIds ?? []);
    const fresh = group.filter((a) => !known.has(a.id));
    if (existing && fresh.length === 0) continue;
    changed = true;

    const top = group.reduce((m, a) => ((SEVERITY_RANK[a.sev] ?? 0) > (SEVERITY_RANK[m.sev] ?? 0) ? a : m));
    const ids = [...new Set([...(existing?.eventIds ?? []), ...group.map((a) => a.id)])];
    const atlas = [...new Set([...(existing?.mitreTechniques ?? []), ...group.flatMap((a) => a.d.atlas ?? [])])];
    const rules = [...new Set(group.map((a) => a.rule))];
    const severity = existing && (SEVERITY_RANK[existing.severity] ?? 0) > (SEVERITY_RANK[top.sev] ?? 0) ? existing.severity : top.sev;
    const data = {
      title: `${top.rule.replaceAll("_", " ")} — ${key}`,
      mcpServer: (top.d.server as string | undefined) ?? existing?.mcpServer ?? null,
      severity,
      riskScore: Math.min(1000, ids.length * 100 + (SEVERITY_RANK[severity] ?? 0) * 150),
      mitreTechniques: atlas,
      eventIds: ids,
      summary: `Correlated by the TRACE engine: ${rules.join(", ")} (${ids.length} alert${ids.length === 1 ? "" : "s"}).`,
      lastSeenAt: new Date(Math.max(...group.map((a) => a.ts)) * 1000),
    };

    let incidentId: string;
    if (!existing) {
      const created = await prisma.incident.create({
        data: { ...data, source: "correlation-engine", sourceKey, firstSeenAt: new Date(Math.min(...group.map((a) => a.ts)) * 1000) },
      });
      incidentId = created.id;
    } else {
      // New evidence on a closed incident reopens it: an attacker coming back
      // after "resolved" is exactly what triage needs to see.
      const reopen = existing.status === "resolved" || existing.status === "false_positive";
      await prisma.incident.update({ where: { id: existing.id }, data: { ...data, ...(reopen ? { status: "open", resolvedAt: null } : {}) } });
      incidentId = existing.id;
    }
    await prisma.incidentAlert.createMany({
      data: fresh.map((a) => ({
        incidentId,
        alertId: a.id,
        rule: a.rule,
        severity: a.sev,
        key: a.key,
        occurredAt: new Date(a.ts * 1000),
        foundBy: a.o ?? null,
        detail: { ...a.d, evidence: a.e ?? [] } as unknown as object,
      })),
      skipDuplicates: true,
    });
  }
  return changed;
}

/**
 * Keeps incidents up to date in the background.
 *
 * Reading the incident list used to trigger this sync, so every open console
 * made the engine and the database do the work again. Now one loop does it,
 * and it slows down while the engine is unreachable instead of hammering it.
 */
export function startIncidentSync(): { stop: () => void; lastError: () => string | null } {
  let timer: NodeJS.Timeout | null = null;
  let stopped = false;
  let error: string | null = null;
  const tick = async () => {
    let delay = 5_000;
    try {
      if (await syncEngineIncidents()) announce("incidents");
      error = null;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
      delay = 30_000;
    }
    if (!stopped) {
      timer = setTimeout(tick, delay);
      timer.unref();
    }
  };
  void tick();
  syncState = { lastError: () => error };
  return {
    stop: () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    },
    lastError: () => error,
  };
}
let syncState: { lastError: () => string | null } = { lastError: () => null };

export const INCIDENT_STATUSES = ["open", "acknowledged", "contained", "resolved", "false_positive"] as const;

export async function listIncidents(p: { cursor?: string; limit?: number; statuses?: string[]; severities?: string[]; q?: string }) {
  const limit = p.limit ?? 50;
  const filter: Prisma.IncidentWhereInput = {
    ...(p.statuses?.length ? { status: { in: p.statuses } } : {}),
    ...(p.severities?.length ? { severity: { in: p.severities } } : {}),
    ...(p.q
      ? {
          OR: [
            { title: { contains: p.q, mode: "insensitive" } },
            { mcpServer: { contains: p.q, mode: "insensitive" } },
            { assignedTo: { contains: p.q, mode: "insensitive" } },
          ],
        }
      : {}),
  };
  const rows = await prisma.incident.findMany({
    where: { AND: [filter, before("lastSeenAt", decodeCursor(p.cursor))] },
    orderBy: [{ lastSeenAt: "desc" }, { id: "desc" }],
    take: limit + 1,
  });
  const { items, nextCursor } = page(rows, limit, (r) => r.lastSeenAt);
  const first = !p.cursor;
  return {
    items: items.map((i) => ({
      id: i.id,
      title: i.title,
      mcpServer: i.mcpServer,
      severity: i.severity,
      status: i.status,
      assignedTo: i.assignedTo,
      riskScore: i.riskScore,
      mitreTechniques: i.mitreTechniques,
      alertCount: i.eventIds.length,
      firstSeenAt: i.firstSeenAt,
      lastSeenAt: i.lastSeenAt,
    })),
    nextCursor,
    total: first ? await prisma.incident.count({ where: filter }) : null,
    byStatus: first ? Object.fromEntries((await prisma.incident.groupBy({ by: ["status"], _count: { _all: true } })).map((r) => [r.status, r._count._all])) : null,
    syncError: syncState.lastError(),
  };
}

export async function getIncident(p: { id: string }) {
  const incident = await prisma.incident.findUnique({
    where: { id: p.id },
    include: {
      notes: { orderBy: { createdAt: "asc" } },
      // Bounded: an incident that keeps growing must not make its own page unusable.
      alerts: { orderBy: [{ occurredAt: "asc" }, { id: "asc" }], take: 300 },
    },
  });
  if (!incident) throw notFound("no such incident");
  return { incident, alertsShown: incident.alerts.length, alertsTotal: incident.eventIds.length };
}

export async function updateIncident(p: { id: string; status?: string; assignedTo?: string }, ctx: Ctx) {
  if (p.status === undefined && p.assignedTo === undefined) throw badRequest("nothing to change");
  const existing = await prisma.incident.findUnique({ where: { id: p.id } });
  if (!existing) throw notFound("no such incident");

  const closing = p.status === "resolved" || p.status === "false_positive";
  const updated = await prisma.incident.update({
    where: { id: p.id },
    data: {
      ...(p.status !== undefined ? { status: p.status, resolvedAt: closing ? new Date() : null } : {}),
      // "" clears the assignment.
      ...(p.assignedTo !== undefined ? { assignedTo: p.assignedTo || null } : {}),
    },
  });

  // The change is written into the incident's own history, so the page tells
  // the story without a trip to the audit log.
  const changes = [
    p.status !== undefined && p.status !== existing.status ? `status: ${existing.status} → ${p.status}` : null,
    p.assignedTo !== undefined && (p.assignedTo || null) !== existing.assignedTo ? `assigned: ${existing.assignedTo ?? "nobody"} → ${p.assignedTo || "nobody"}` : null,
  ].filter(Boolean);
  if (changes.length) {
    await prisma.incidentNote.create({ data: { incidentId: p.id, authorEmail: ctx.user.email, body: `[change] ${changes.join("; ")}` } });
  }
  announce("incidents");
  return { id: updated.id, status: updated.status, assignedTo: updated.assignedTo };
}

export async function addIncidentNote(p: { id: string; body: string }, ctx: Ctx) {
  const exists = await prisma.incident.findUnique({ where: { id: p.id }, select: { id: true } });
  if (!exists) throw notFound("no such incident");
  const note = await prisma.incidentNote.create({ data: { incidentId: p.id, authorEmail: ctx.user.email, body: p.body } });
  announce("incidents");
  return { note };
}
