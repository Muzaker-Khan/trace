import * as admin from "./admin.ts";
import * as ai from "./ai.ts";
import * as pentest from "./pentest.ts";
import * as trace from "./trace.ts";
import type { Ctx } from "./trace.ts";
import type { Module, Action } from "../services/permissions.ts";
import * as v from "../lib/validate.ts";

/**
 * Every call the console can make, in one table: the handler, the permission
 * it needs, and the exact shape of its parameters. The router (routes/rpc.ts)
 * refuses anything not listed, checks the permission, validates the
 * parameters against the shape, and writes the audit record — so none of
 * those four can be forgotten for a new call.
 */
export interface RpcEntry {
  // The shape is checked before the handler runs; `any` here only spares
  // every entry from restating its parameter type.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  fn: (params: any, ctx: Ctx) => Promise<unknown>;
  module: Module;
  action: Action;
  params: v.Validator<unknown>;
  /** Parameter names left out of the audit record (passwords). */
  secret?: string[];
}

const toolName = v.str({ min: 1, max: 100, pattern: /^[A-Za-z0-9_-]+$/ });
const reason = v.str({ min: 3, max: 300 });
const listPage = { cursor: v.opt(v.cursor), limit: v.opt(v.pageSize), q: v.opt(v.search) };
const severities = v.opt(v.arr(v.severity, { max: 5 }));
const blockKind = v.oneOf(["session", "destination", "tool"]);
const blockValue = v.str({ min: 1, max: 300, pattern: /^[^\u0000-\u001f]+$/ });

// AI provider fallback. A provider is a name, a wire format, a base URL, a
// model and an optional key. Base URLs and keys are refused if they carry
// control characters or spaces, so a configured provider can't smuggle them
// into an outbound request.
const aiKind = v.oneOf(["openai", "ollama", "anthropic"]);
const aiLabel = v.str({ min: 1, max: 60, pattern: /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$/ });
const aiBaseUrl = v.str({ min: 8, max: 300, pattern: /^https?:\/\/[^\u0000-\u001f ]+$/ });
const aiModel = v.str({ min: 1, max: 120, pattern: /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$/ });
const aiKey = v.str({ min: 1, max: 400, pattern: /^[^\u0000-\u001f ]+$/ });
const aiHeaders = v.record({ maxKeys: 12 });
const aiTimeout = v.int({ min: 1000, max: 120_000 });

export const registry: Record<string, RpcEntry> = {
  // --- overview and health
  getOverview: { fn: trace.getOverview, module: "trace", action: "view", params: v.none },
  getAlertTrend: { fn: trace.getAlertTrend, module: "trace", action: "view", params: v.obj({ hours: v.int({ min: 1, max: 24 * 30 }) }) },
  getServiceHealth: { fn: trace.getServiceHealth, module: "trace", action: "view", params: v.none },

  // --- events: alerts, responses, telemetry
  listEvents: {
    fn: trace.listEvents,
    module: "trace",
    action: "view",
    params: v.obj({
      ...listPage,
      scope: v.opt(v.oneOf(["alerts", "response", "telemetry", "findings", "all"])),
      kinds: v.opt(v.arr(v.oneOf(trace.EVENT_KINDS), { max: trace.EVENT_KINDS.length })),
      severities,
      since: v.opt(v.isoDate()),
      until: v.opt(v.isoDate()),
    }),
  },
  getEvent: { fn: trace.getEvent, module: "trace", action: "view", params: v.obj({ id: v.id }) },

  // --- static analysis
  listFindings: { fn: trace.listFindings, module: "trace", action: "view", params: v.none },
  listToolContracts: { fn: trace.listToolContracts, module: "trace", action: "view", params: v.none },

  // --- incidents
  listIncidents: {
    fn: trace.listIncidents,
    module: "trace",
    action: "view",
    params: v.obj({ ...listPage, statuses: v.opt(v.arr(v.oneOf(trace.INCIDENT_STATUSES), { max: 5 })), severities }),
  },
  getIncident: { fn: trace.getIncident, module: "trace", action: "view", params: v.obj({ id: v.id }) },
  updateIncident: {
    fn: trace.updateIncident,
    module: "trace",
    action: "escalate",
    params: v.obj({ id: v.id, status: v.opt(v.oneOf(trace.INCIDENT_STATUSES)), assignedTo: v.opt(v.str({ min: 0, max: 254 })) }),
  },
  addIncidentNote: { fn: trace.addIncidentNote, module: "trace", action: "escalate", params: v.obj({ id: v.id, body: v.str({ min: 1, max: 4000 }) }) },

  // --- investigation
  listScenarios: { fn: trace.listScenarios, module: "trace", action: "view", params: v.none },
  getLastRun: { fn: trace.getLastRun, module: "trace", action: "view", params: v.none },
  // escalate: running a scripted attack is an active security action, not a read.
  runScenario: { fn: trace.runScenario, module: "trace", action: "escalate", params: v.obj({ name: v.str({ min: 1, max: 100, pattern: /^[A-Za-z0-9_-]+$/ }) }) },

  // --- enforcement
  listQuarantinedTools: { fn: trace.listQuarantinedTools, module: "trace", action: "view", params: v.none },
  listGateBlocks: { fn: trace.listGateBlocks, module: "trace", action: "view", params: v.none },
  quarantineTools: { fn: trace.quarantineTools, module: "trace", action: "escalate", params: v.obj({ tools: v.arr(toolName, { min: 1, max: 20 }), reason }) },
  gateBlock: { fn: trace.gateBlock, module: "trace", action: "escalate", params: v.obj({ kind: blockKind, value: blockValue, reason }) },
  // Lifting a block or a quarantine re-exposes something that was stopped for
  // a reason — admin only.
  gateRelease: { fn: trace.gateRelease, module: "trace", action: "admin", params: v.obj({ kind: blockKind, value: blockValue }) },
  releaseQuarantine: { fn: trace.releaseQuarantine, module: "trace", action: "admin", params: v.obj({ tools: v.arr(toolName, { min: 1, max: 20 }) }) },

  // --- correlation engine
  getEngineStatus: { fn: trace.getEngineStatus, module: "trace", action: "view", params: v.none },
  listEngineAlerts: { fn: trace.listEngineAlerts, module: "trace", action: "view", params: v.obj({ limit: v.opt(v.int({ min: 1, max: 200 })) }) },
  getBenchmarkResults: { fn: trace.getBenchmarkResults, module: "trace", action: "view", params: v.none },
  getBenchmarkStatus: { fn: trace.getBenchmarkStatus, module: "trace", action: "view", params: v.none },
  startLiveStream: { fn: trace.startLiveStream, module: "trace", action: "escalate", params: v.obj({ rate: v.int({ min: 100, max: 20_000 }) }) },
  stopLiveStream: { fn: trace.stopLiveStream, module: "trace", action: "escalate", params: v.none },
  runBenchmark: { fn: trace.runBenchmark, module: "trace", action: "edit", params: v.obj({ preset: v.oneOf(["smoke", "quick"]) }) },
  // admin: deliberately crashing infrastructure is fault injection, not triage.
  killEngineWorker: { fn: trace.killEngineWorker, module: "trace", action: "admin", params: v.obj({ worker: v.opt(v.str({ min: 1, max: 100, pattern: /^[A-Za-z0-9_.:-]+$/ })) }) },

  // --- active pentester (pentester)
  getPentesterHealth: { fn: pentest.getPentesterHealth, module: "trace", action: "view", params: v.none },
  listPentestScans: { fn: pentest.listPentestScans, module: "trace", action: "view", params: v.none },
  getPentest: { fn: pentest.getPentest, module: "trace", action: "view", params: v.obj({ scanId: v.id }) },
  // Launching an active scan sends crafted tool calls at a target — an active
  // security action, like running a scenario.
  startPentest: {
    fn: pentest.startPentest,
    module: "trace",
    action: "escalate",
    params: v.obj({
      targetUrl: v.opt(v.str({ min: 8, max: 500, pattern: /^https?:\/\/[^\u0000-\u001f ]+$/ })),
      budget: v.opt(v.int({ min: 1, max: 50_000 })),
      seed: v.opt(v.int({ min: 0, max: 2_147_483_647 })),
      includeDestructive: v.opt(v.bool()),
    }),
  },
  stopPentest: { fn: pentest.stopPentest, module: "trace", action: "escalate", params: v.obj({ scanId: v.id }) },

  // --- AI provider fallback (lib/aiRouter.ts). A viewer can see the chain's
  // state; only an administrator can add, change, test or reorder providers,
  // because that is where API keys are handled.
  getAiStatus: { fn: ai.getAiStatus, module: "trace", action: "view", params: v.none },
  listAiProviders: { fn: ai.listAiProviders, module: "admin", action: "admin", params: v.none },
  createAiProvider: {
    fn: ai.createAiProvider,
    module: "admin",
    action: "admin",
    params: v.obj({ label: aiLabel, kind: aiKind, baseUrl: aiBaseUrl, model: aiModel, apiKey: v.opt(aiKey), headers: v.opt(aiHeaders), timeoutMs: v.opt(aiTimeout), enabled: v.opt(v.bool()) }),
    secret: ["apiKey"],
  },
  updateAiProvider: {
    fn: ai.updateAiProvider,
    module: "admin",
    action: "admin",
    params: v.obj({ id: v.id, label: v.opt(aiLabel), kind: v.opt(aiKind), baseUrl: v.opt(aiBaseUrl), model: v.opt(aiModel), apiKey: v.opt(aiKey), clearKey: v.opt(v.bool()), headers: v.opt(aiHeaders), timeoutMs: v.opt(aiTimeout), enabled: v.opt(v.bool()) }),
    secret: ["apiKey"],
  },
  deleteAiProvider: { fn: ai.deleteAiProvider, module: "admin", action: "admin", params: v.obj({ id: v.id }) },
  reorderAiProviders: { fn: ai.reorderAiProviders, module: "admin", action: "admin", params: v.obj({ ids: v.arr(v.id, { min: 1, max: 50 }) }) },
  testAiProvider: {
    fn: ai.testAiProvider,
    module: "admin",
    action: "admin",
    params: v.obj({ id: v.opt(v.id), kind: v.opt(aiKind), baseUrl: v.opt(aiBaseUrl), model: v.opt(aiModel), apiKey: v.opt(aiKey), headers: v.opt(aiHeaders), timeoutMs: v.opt(aiTimeout) }),
    secret: ["apiKey"],
  },

  // --- administration
  listUsers: { fn: admin.listUsers, module: "admin", action: "admin", params: v.none },
  listRoles: { fn: admin.listRoles, module: "admin", action: "admin", params: v.none },
  createUser: {
    fn: admin.createUser,
    module: "admin",
    action: "admin",
    params: v.obj({ email: v.email, name: v.str({ min: 1, max: 100 }), password: v.password, roleId: v.id }),
    secret: ["password"],
  },
  updateUserRole: { fn: admin.updateUserRole, module: "admin", action: "admin", params: v.obj({ userId: v.id, roleId: v.id }) },
  setUserDisabled: { fn: admin.setUserDisabled, module: "admin", action: "admin", params: v.obj({ userId: v.id, disabled: v.bool() }) },
  resetUserPassword: { fn: admin.resetUserPassword, module: "admin", action: "admin", params: v.obj({ userId: v.id, password: v.password }), secret: ["password"] },
  listSessions: { fn: admin.listSessions, module: "admin", action: "admin", params: v.none },
  revokeSession: { fn: admin.revokeSession, module: "admin", action: "admin", params: v.obj({ sessionId: v.id }) },
  listAudit: {
    fn: admin.listAudit,
    module: "admin",
    action: "admin",
    params: v.obj({ ...listPage, outcomes: v.opt(v.arr(v.oneOf(["success", "denied", "error"]), { max: 3 })) }),
  },
};

/** Reads that change nothing. Everything else is written to the audit trail. */
export const READ_ONLY = new Set(Object.entries(registry).filter(([name]) => /^(get|list)/.test(name)).map(([name]) => name));
