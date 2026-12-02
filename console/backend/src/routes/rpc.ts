import { Router } from "express";

import { READ_ONLY, registry } from "../connectors/registry.ts";
import { audit } from "../lib/audit.ts";
import { HttpError, notFound } from "../lib/errors.ts";
import { assertPermission } from "../middleware/rbac.ts";
import { requireAuth, requirePasswordChanged } from "../middleware/auth.ts";

export const rpcRouter = Router();

// One entry point for every console call: POST /api/rpc/<name> with
// { "params": { ... } }. The name must be in the registry; the caller must be
// signed in and hold the entry's permission; the parameters must match the
// entry's shape. Reads fire on every refresh and would bury the audit trail,
// so only calls that change something are recorded — with who, what and the
// outcome.
rpcRouter.post<{ fn: string }>("/:fn", requireAuth, requirePasswordChanged, async (req, res) => {
  const name = req.params.fn;
  const entry = Object.hasOwn(registry, name) ? registry[name] : undefined;
  if (!entry) throw notFound("unknown call");

  assertPermission(req, entry.module, entry.action);
  const params = entry.params(req.body?.params, "params");

  const record = !READ_ONLY.has(name);
  const logged = record ? redact(params as Record<string, unknown>, entry.secret) : undefined;
  try {
    const result = await entry.fn(params, { user: req.user! });
    if (record) {
      await audit({
        action: `rpc.${name}`,
        userId: req.user!.sub,
        userEmail: req.user!.email,
        targetType: "rpc",
        targetId: name,
        detail: { params: logged, requiredPermission: `${entry.module}:${entry.action}`, ...auditResult(result) },
        req,
      });
    }
    res.json({ ok: true, result });
  } catch (err) {
    if (record) {
      await audit({
        action: `rpc.${name}`,
        userId: req.user!.sub,
        userEmail: req.user!.email,
        targetType: "rpc",
        targetId: name,
        outcome: "error",
        detail: { params: logged, error: err instanceof HttpError ? err.message : "internal error" },
        req,
      });
    }
    throw err;
  }
});

function redact(params: Record<string, unknown>, secret: string[] = []): Record<string, unknown> {
  return Object.fromEntries(Object.entries(params ?? {}).map(([k, val]) => [k, secret.includes(k) ? "[not recorded]" : val]));
}

/** Small, flat results (who was affected, how many sessions ended) are worth
 *  keeping beside the request; anything larger is not an audit fact. */
function auditResult(result: unknown): { result?: unknown } {
  if (!result || typeof result !== "object") return {};
  const flat = Object.entries(result as Record<string, unknown>).filter(([, val]) => val === null || ["string", "number", "boolean"].includes(typeof val));
  return flat.length && flat.length <= 8 ? { result: Object.fromEntries(flat) } : {};
}
