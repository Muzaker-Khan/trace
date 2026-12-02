// Shapes of what the backend returns (console/backend/src/connectors).

export type Severity = "informational" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
  /** Sent with the first page only. */
  total: number | null;
}

export interface EventRow {
  id: string;
  occurredAt: string;
  activityName: string;
  mcpServer: string | null;
  toolName: string | null;
  severity: string;
  summary: string;
}

export interface EventDetail {
  event: EventRow & { raw: unknown; ocsfClassUid: number; agentId: string | null; createdAt: string };
  around: Array<Omit<EventRow, "mcpServer">>;
}

export interface ServiceState {
  name: string;
  role: string;
  ok: boolean;
  ms: number;
  detail: string | null;
}

export interface ServiceHealth {
  checkedAt: string;
  services: ServiceState[];
  controlTokenConfigured: boolean;
}

export interface Overview {
  riskPosture: string;
  findings: { total: number; bySeverity: Record<string, number> } | null;
  scannerError: string | null;
  alerts24h: { total: number; bySeverity: Record<string, number> };
  incidents: { open: number; byStatus: Record<string, number>; openBySeverity: Record<string, number> };
  topTools: Array<{ name: string; count: number }>;
  topKinds: Array<{ name: string; count: number }>;
  tools: { fingerprinted: number; drifted: number };
  quarantined: number | null;
  gateway: { reachable: boolean; serverName: string | null; error: string | null };
  engine: { reachable: boolean; workersAlive: number; alertsPublished: number; liveTraffic: boolean; error: string | null };
}

export interface Trend {
  unit: "hour" | "day";
  buckets: Array<{ t: string; bySeverity: Record<string, number> }>;
}

export interface Finding {
  source: string;
  target: string;
  tool_name: string | null;
  category: string;
  severity: string;
  evidence: string;
  score: number | null;
}

export interface ToolContract {
  id: string;
  mcpServer: string;
  toolName: string;
  descriptionHash: string;
  description: string;
  firstSeenAt: string;
  lastSeenAt: string;
  changeCount: number;
}

export const INCIDENT_STATUSES = ["open", "acknowledged", "contained", "resolved", "false_positive"] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export interface IncidentRow {
  id: string;
  title: string;
  mcpServer: string | null;
  severity: string;
  status: string;
  assignedTo: string | null;
  riskScore: number;
  mitreTechniques: string[];
  alertCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface IncidentPageData extends Page<IncidentRow> {
  byStatus: Record<string, number> | null;
  syncError: string | null;
}

export interface IncidentAlert {
  id: string;
  alertId: string;
  rule: string;
  severity: string;
  key: string;
  occurredAt: string;
  foundBy: string | null;
  detail: Record<string, unknown>;
}

export interface IncidentNote {
  id: string;
  authorEmail: string;
  body: string;
  createdAt: string;
}

export interface IncidentDetail {
  incident: Omit<IncidentRow, "alertCount"> & {
    summary: string | null;
    source: string | null;
    sourceKey: string | null;
    resolvedAt: string | null;
    eventIds: string[];
    alerts: IncidentAlert[];
    notes: IncidentNote[];
  };
  alertsShown: number;
  alertsTotal: number;
}

export interface ChainAlert {
  name: string;
  severity: string;
  firstTool: string;
  secondTool: string;
  evidence: string;
}

export interface ResponseInjection {
  toolName: string;
  severity: string;
  confidence: number;
  categories: string[];
  reason: string;
  excerpt: string;
}

export interface RunResult {
  scenario: string;
  description: string;
  mcpServer?: string;
  calls: Array<{ tool: string; arguments: Record<string, unknown>; ok: boolean; error: string | null }>;
  chainAlerts: ChainAlert[];
  responseInjections?: ResponseInjection[];
  iads: { score: number; severity: string; expectedTools: string[]; actualTools: string[]; divergentTools: string[]; explanation: string };
  baselineDeviations: string[];
}

export interface Quarantine {
  reachable: boolean;
  quarantined: string[];
  baselineForbidden: string[];
  error: string | null;
}

export interface GateBlock {
  kind: "session" | "destination" | "tool";
  value: string;
  reason: string | null;
  operator: string | null;
  at: string;
}

export interface EngineWorker {
  id: string;
  alive: boolean;
  heartbeat_age_s: number;
  partitions: number[];
  events: number;
  busy_s: number;
  takeovers: number;
  checkpoints: number;
}

export interface EngineStatus {
  reachable: boolean;
  error?: string;
  partitions?: number;
  plan?: { strategy: string; partition_key: string };
  workers?: EngineWorker[];
  owners?: Array<string | null>;
  lag_entries?: number[];
  correlator?: { alerts_published?: number; facts_in?: number; duplicate_alerts?: number } | null;
  router?: { running: boolean; rate: number; sent: number; loops: number; error: string | null };
  collector?: { events: number; denied: number; files: number; at: number } | null;
}

export interface EngineAlert {
  id: string;
  rule: string;
  sev: string;
  key: string;
  ts: number;
  e: string[];
  d: Record<string, unknown> & { atlas?: string[] };
  o: string;
  i: number;
  sk: number;
}

export interface BenchRecord {
  experiment: string;
  mode: string;
  strategy: string;
  partition_key: string;
  workers: number;
  events: number;
  elapsed_s: number;
  speedup?: number;
  fidelity?: { recall_vs_sequential: number; identical: boolean };
  comm?: Record<string, number>;
  extra?: {
    ckpt_every?: number;
    recovery?: { recovery_s: number | null; replayed_entries: number } | null;
    verify?: { policy: string; liar?: number | null; overhead_pct?: number; disagreements?: number } | null;
  } | null;
  injection_recall?: number;
  correlator?: { duplicate_alerts?: number };
}

export interface BenchDoc {
  name?: string;
  preset: string;
  environment: Record<string, unknown>;
  records: BenchRecord[];
}

export interface AdminUser {
  id: string;
  email: string;
  name: string;
  role: string;
  roleId: string;
  disabled: boolean;
  mustChangePassword: boolean;
  activeSessions: number;
  createdAt: string;
}

export interface AdminRole {
  id: string;
  name: string;
  isBuiltIn: boolean;
  users: number;
  permissions: string[];
}

export interface AdminSession {
  id: string;
  userEmail: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  ip: string | null;
  userAgent: string | null;
  current: boolean;
}

export interface AuditRow {
  id: string;
  at: string;
  action: string;
  userEmail: string | null;
  outcome: string;
  targetType: string | null;
  targetId: string | null;
  sourceIp: string | null;
  detail: unknown;
}

// --- active pentester (pentester) ---

export interface PentesterHealth {
  reachable: boolean;
  authConfigured: boolean;
  scope: string[];
  oast: { httpAuthority: string; dnsDomain: string | null; reachableHost: string } | null;
  defaultTarget: string;
  error?: string;
}

export interface PentestEvidence {
  tool: string;
  parameter: string;
  attackRequest: unknown;
  attackResponse: string;
  attackError: string | null;
  controlRequest: unknown;
  controlResponse: string | null;
  oracle: string;
  detail: string;
  oastCallback: { kind: string; sourceIp: string; at: number; detail: string } | null;
  latencyS: number | null;
  controlLatencyS: number | null;
}

export interface PentestFinding {
  checkId: string;
  attackClass: string;
  owaspMcp: string | null;
  cwe: string;
  tool: string;
  parameter: string;
  severity: string;
  confidence: string;
  title: string;
  payload: string;
  fingerprint: string;
  at: number;
  evidence: PentestEvidence;
}

export interface PentestReport {
  target: string;
  rulesVersion: string;
  rootSeed: number;
  stats: {
    tools: number;
    parameters: number;
    probesSent: number;
    toolsSkipped: string[];
    aborted: boolean;
    durationS: number;
    oast: boolean;
  };
  confirmed: PentestFinding[];
  candidateCount: number;
}

export interface PentestScanStatus {
  scanId: string;
  status: "running" | "done" | "error";
  target: string;
  startedAt: number;
  progress?: { probesSent: number; tools: number };
  report?: PentestReport;
  error?: string;
}

export interface PentestScanRow {
  scanId: string;
  target: string;
  startedAt: number;
  by: string;
  persisted: boolean;
}

// --- AI provider fallback (lib/aiRouter.ts) ---

export type AiKind = "openai" | "ollama" | "anthropic";

export interface AiProviderRow {
  id: string;
  label: string;
  kind: AiKind;
  baseUrl: string;
  model: string;
  enabled: boolean;
  priority: number;
  timeoutMs: number;
  headers: Record<string, string>;
  hasKey: boolean;
  keyHint: string | null;
  inCooldown: boolean;
  createdAt: string;
}

export interface AiStatus {
  keySource: "env" | "file";
  total: number;
  enabled: number;
  providers: Array<{ id: string; label: string; kind: AiKind; model: string; enabled: boolean; priority: number; hasKey: boolean; inCooldown: boolean; cooldownMs: number }>;
}

export interface AiTestResult {
  ok: boolean;
  latencyMs: number;
  status?: number;
  model?: string;
  sample?: string;
  error?: string;
}
