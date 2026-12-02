import type { Request } from "express";

import { announce } from "./bus.ts";
import { log } from "./log.ts";
import { prisma } from "./prisma.ts";

/**
 * Append-only record of operator actions.
 *
 * Detection output (McpEvent) answers "what did the monitored system do".
 * This answers "what did a person do to TRACE" — who signed in, who ran an
 * attack scenario, who released a quarantine, who changed a role. Those are
 * separate questions and mixing them into one stream makes both harder to
 * read, so they live in separate tables.
 *
 * Never throws: an audit write failing must not take down the request it is
 * describing. It logs loudly instead, because silently losing an audit trail
 * is its own security problem.
 */
export interface AuditEntry {
  action: string;
  userId?: string | null;
  userEmail?: string | null;
  targetType?: string | null;
  targetId?: string | null;
  outcome?: "success" | "denied" | "error";
  detail?: Record<string, unknown>;
  req?: Request;
}

/** The client address as Express resolved it. X-Forwarded-For is believed
 *  only when TRACE_TRUST_PROXY says a proxy is in front; otherwise the header
 *  is attacker-controlled and would let a caller forge its own address here. */
export function clientIp(req?: Request): string | null {
  if (!req) return null;
  return req.ip ?? req.socket?.remoteAddress ?? null;
}

export async function audit(entry: AuditEntry): Promise<void> {
  try {
    await prisma.auditLog.create({
      data: {
        action: entry.action,
        userId: entry.userId ?? null,
        userEmail: entry.userEmail?.slice(0, 254) ?? null,
        targetType: entry.targetType ?? null,
        targetId: entry.targetId?.slice(0, 200) ?? null,
        outcome: entry.outcome ?? "success",
        detail: { ...(entry.detail ?? {}), ...(entry.req?.id ? { requestId: entry.req.id } : {}) } as object,
        sourceIp: clientIp(entry.req),
      },
    });
    announce("admin");
  } catch (e) {
    log.error("AUDIT WRITE FAILED", { action: entry.action, err: e });
  }
}
