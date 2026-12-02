import type { Request } from "express";

import { audit } from "../lib/audit.ts";
import { forbidden } from "../lib/errors.ts";

// A permission is satisfied by an exact "module:action" match, or by
// "module:admin", which covers every action on that module. Enforcement is
// here, on the server; what the console hides or shows is only convenience.

export function hasPermission(perms: string[], module: string, action: string): boolean {
  return perms.includes(`${module}:${action}`) || perms.includes(`${module}:admin`);
}

/** Throws 403 unless the request's user holds the permission. */
export function assertPermission(req: Request, module: string, action: string): void {
  const perms = req.user?.perms ?? [];
  if (hasPermission(perms, module, action)) return;
  // Every denial is audited, including reads: a signed-in user probing calls
  // their role doesn't cover is a signal in itself (a stolen session, or an
  // insider testing the boundary), and it is rare enough not to drown the log
  // the way successful reads would.
  void audit({
    action: "rbac.denied",
    userId: req.user?.sub,
    userEmail: req.user?.email,
    targetType: "permission",
    targetId: `${module}:${action}`,
    outcome: "denied",
    detail: { path: req.path, method: req.method, held: perms },
    req,
  });
  throw forbidden(`missing permission ${module}:${action}`);
}
