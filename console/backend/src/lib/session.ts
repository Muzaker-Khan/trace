import { createHash, randomBytes } from "node:crypto";
import type { Request, Response } from "express";

import { config, SESSION_COOKIE } from "../config.ts";
import { prisma } from "./prisma.ts";

/**
 * Server-side sessions.
 *
 * The browser holds one cookie with a random 256-bit token. It is HttpOnly,
 * so page script (and therefore an injected script) can't read it, and
 * SameSite=Strict, so another site can't make the browser send it. The
 * database stores only the token's SHA-256.
 *
 * Who the user is and what they may do is read from the database for each
 * request, not carried in the token. So disabling an account, changing a role
 * or signing out ends the access at once — a self-contained token would keep
 * working until it expired.
 */
export interface SessionUser {
  sub: string;
  email: string;
  name: string;
  role: string;
  perms: string[]; // "module:action"
  sessionId: string;
  mustChangePassword: boolean;
}

const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");

// A short cache so a page that fires six requests does one lookup, not six.
// Every revocation path below clears it, so it never outlives a revocation.
const CACHE_MS = 5_000;
const cache = new Map<string, { at: number; user: SessionUser; expiresAt: number }>();

export function forgetCachedSessions(): void {
  cache.clear();
}

export function readCookie(req: Request, name: string): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

function setCookie(res: Response, value: string, maxAgeSeconds: number): void {
  const attrs = [`${SESSION_COOKIE}=${value}`, "Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAgeSeconds}`];
  if (config.session.secure) attrs.push("Secure");
  res.setHeader("Set-Cookie", attrs.join("; "));
}

export async function startSession(userId: string, req: Request, res: Response): Promise<void> {
  const token = randomBytes(32).toString("base64url");
  const now = Date.now();
  const absolute = now + config.session.absoluteHours * 3_600_000;
  await prisma.session.create({
    data: {
      tokenHash: hashToken(token),
      userId,
      expiresAt: new Date(Math.min(absolute, now + config.session.idleMinutes * 60_000)),
      absoluteExpiresAt: new Date(absolute),
      ip: req.ip ?? null,
      userAgent: (req.headers["user-agent"] ?? "").slice(0, 300) || null,
    },
  });
  setCookie(res, token, config.session.absoluteHours * 3600);
}

/** The signed-in user for this request, or null. */
export async function currentUser(req: Request): Promise<SessionUser | null> {
  const token = readCookie(req, SESSION_COOKIE);
  if (!token || token.length > 100) return null;
  const tokenHash = hashToken(token);
  const now = Date.now();

  const hit = cache.get(tokenHash);
  if (hit && now - hit.at < CACHE_MS && hit.expiresAt > now) return hit.user;

  const session = await prisma.session.findUnique({
    where: { tokenHash },
    include: { user: { include: { role: { include: { permissions: true } } } } },
  });
  if (!session) return null;
  if (session.expiresAt.getTime() <= now || session.absoluteExpiresAt.getTime() <= now || session.user.disabledAt) {
    await prisma.session.delete({ where: { id: session.id } }).catch(() => {});
    cache.delete(tokenHash);
    return null;
  }

  // Sliding idle limit, written at most once a minute so reads stay cheap.
  let expiresAt = session.expiresAt.getTime();
  if (now - session.lastSeenAt.getTime() > 60_000) {
    expiresAt = Math.min(session.absoluteExpiresAt.getTime(), now + config.session.idleMinutes * 60_000);
    await prisma.session
      .update({ where: { id: session.id }, data: { lastSeenAt: new Date(now), expiresAt: new Date(expiresAt) } })
      .catch(() => {});
  }

  const user: SessionUser = {
    sub: session.user.id,
    email: session.user.email,
    name: session.user.name,
    role: session.user.role.name,
    perms: session.user.role.permissions.map((p) => `${p.module}:${p.action}`),
    sessionId: session.id,
    mustChangePassword: session.user.mustChangePassword,
  };
  cache.set(tokenHash, { at: now, user, expiresAt });
  if (cache.size > 5_000) cache.clear();
  return user;
}

export async function endSession(req: Request, res: Response): Promise<void> {
  const token = readCookie(req, SESSION_COOKIE);
  if (token) await prisma.session.deleteMany({ where: { tokenHash: hashToken(token) } });
  forgetCachedSessions();
  setCookie(res, "", 0);
}

/** Signs a user out everywhere — after a password or role change, or when an
 *  administrator disables the account. `exceptSessionId` keeps the session
 *  that made the change (someone changing their own password stays in). */
export async function endSessionsOf(userId: string, exceptSessionId?: string): Promise<number> {
  const { count } = await prisma.session.deleteMany({
    where: { userId, ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}) },
  });
  forgetCachedSessions();
  return count;
}

export async function endSessionById(sessionId: string): Promise<boolean> {
  const { count } = await prisma.session.deleteMany({ where: { id: sessionId } });
  forgetCachedSessions();
  return count > 0;
}

/** Expired rows are only otherwise removed when their cookie comes back. */
export function startSessionSweeper(): NodeJS.Timeout {
  const sweep = () =>
    prisma.session
      .deleteMany({ where: { OR: [{ expiresAt: { lt: new Date() } }, { absoluteExpiresAt: { lt: new Date() } }] } })
      .catch(() => {});
  const timer = setInterval(sweep, 10 * 60_000);
  timer.unref();
  void sweep();
  return timer;
}
