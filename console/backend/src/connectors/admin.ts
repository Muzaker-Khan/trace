// Administration: users, roles, sessions and the audit trail. Every call here
// needs admin:admin (registry.ts).

import bcrypt from "bcryptjs";
import type { Prisma } from "@prisma/client";

import { before, decodeCursor, page } from "../lib/cursor.ts";
import { badRequest, notFound } from "../lib/errors.ts";
import { prisma } from "../lib/prisma.ts";
import { endSessionById, endSessionsOf } from "../lib/session.ts";
import { BCRYPT_COST } from "../routes/auth.ts";
import type { Ctx } from "./trace.ts";

export async function listUsers() {
  const users = await prisma.user.findMany({ include: { role: true, _count: { select: { sessions: true } } }, orderBy: { email: "asc" } });
  return {
    users: users.map((u) => ({
      id: u.id,
      email: u.email,
      name: u.name,
      role: u.role.name,
      roleId: u.roleId,
      disabled: Boolean(u.disabledAt),
      mustChangePassword: u.mustChangePassword,
      activeSessions: u._count.sessions,
      createdAt: u.createdAt,
    })),
  };
}

export async function listRoles() {
  const roles = await prisma.role.findMany({ include: { permissions: true, _count: { select: { users: true } } }, orderBy: { name: "asc" } });
  return {
    roles: roles.map((r) => ({
      id: r.id,
      name: r.name,
      isBuiltIn: r.isBuiltIn,
      users: r._count.users,
      permissions: r.permissions.map((p) => `${p.module}:${p.action}`).sort(),
    })),
  };
}

// The administrator sets a first password and the new user must replace it
// at first sign-in, so the administrator never knows a password in use.
export async function createUser(p: { email: string; name: string; password: string; roleId: string }) {
  const email = p.email.toLowerCase();
  if (await prisma.user.findUnique({ where: { email } })) throw badRequest("a user with that email already exists");
  if (!(await prisma.role.findUnique({ where: { id: p.roleId } }))) throw badRequest("no such role");
  const user = await prisma.user.create({
    data: { email, name: p.name, passwordHash: await bcrypt.hash(p.password, BCRYPT_COST), roleId: p.roleId, mustChangePassword: true },
  });
  return { id: user.id, email: user.email };
}

async function lastAdminGuard(userId: string, what: string) {
  const user = await prisma.user.findUnique({ where: { id: userId }, include: { role: { include: { permissions: true } } } });
  if (!user) throw notFound("no such user");
  const isAdmin = user.role.permissions.some((x) => x.module === "admin" && x.action === "admin");
  if (!isAdmin || user.disabledAt) return user;
  const otherAdmins = await prisma.user.count({
    where: { id: { not: userId }, disabledAt: null, role: { permissions: { some: { module: "admin", action: "admin" } } } },
  });
  // Without this an administrator could lock everyone, themselves included,
  // out of administration with one click.
  if (otherAdmins === 0) throw badRequest(`can't ${what} the last active administrator`);
  return user;
}

export async function updateUserRole(p: { userId: string; roleId: string }) {
  const role = await prisma.role.findUnique({ where: { id: p.roleId }, include: { permissions: true } });
  if (!role) throw badRequest("no such role");
  const keepsAdmin = role.permissions.some((x) => x.module === "admin" && x.action === "admin");
  const user = keepsAdmin ? await prisma.user.findUnique({ where: { id: p.userId }, include: { role: true } }) : await lastAdminGuard(p.userId, "demote");
  if (!user) throw notFound("no such user");
  await prisma.user.update({ where: { id: p.userId }, data: { roleId: p.roleId } });
  // Sessions are ended so the new role applies from a clean sign-in, with no
  // page left open showing controls the user no longer has.
  const ended = await endSessionsOf(p.userId);
  return { subject: user.email, fromRole: user.role.name, toRole: role.name, sessionsEnded: ended };
}

export async function setUserDisabled(p: { userId: string; disabled: boolean }, ctx: Ctx) {
  if (p.disabled && p.userId === ctx.user.sub) throw badRequest("you can't disable your own account");
  const user = p.disabled ? await lastAdminGuard(p.userId, "disable") : await prisma.user.findUnique({ where: { id: p.userId } });
  if (!user) throw notFound("no such user");
  await prisma.user.update({ where: { id: p.userId }, data: { disabledAt: p.disabled ? new Date() : null } });
  const ended = p.disabled ? await endSessionsOf(p.userId) : 0;
  return { subject: user.email, disabled: p.disabled, sessionsEnded: ended };
}

export async function resetUserPassword(p: { userId: string; password: string }) {
  const user = await prisma.user.findUnique({ where: { id: p.userId } });
  if (!user) throw notFound("no such user");
  await prisma.user.update({
    where: { id: p.userId },
    data: { passwordHash: await bcrypt.hash(p.password, BCRYPT_COST), mustChangePassword: true },
  });
  const ended = await endSessionsOf(p.userId);
  return { subject: user.email, sessionsEnded: ended };
}

export async function listSessions(_p: unknown, ctx: Ctx) {
  const sessions = await prisma.session.findMany({
    where: { expiresAt: { gt: new Date() } },
    include: { user: { select: { email: true } } },
    orderBy: { lastSeenAt: "desc" },
    take: 200,
  });
  return {
    sessions: sessions.map((s) => ({
      id: s.id,
      userEmail: s.user.email,
      createdAt: s.createdAt,
      lastSeenAt: s.lastSeenAt,
      expiresAt: s.expiresAt,
      ip: s.ip,
      userAgent: s.userAgent,
      current: s.id === ctx.user.sessionId,
    })),
  };
}

export async function revokeSession(p: { sessionId: string }) {
  if (!(await endSessionById(p.sessionId))) throw notFound("no such session");
  return { ok: true };
}

export async function listAudit(p: { cursor?: string; limit?: number; outcomes?: string[]; q?: string }) {
  const limit = p.limit ?? 50;
  const filter: Prisma.AuditLogWhereInput = {
    ...(p.outcomes?.length ? { outcome: { in: p.outcomes } } : {}),
    ...(p.q
      ? {
          OR: [
            { action: { contains: p.q, mode: "insensitive" } },
            { userEmail: { contains: p.q, mode: "insensitive" } },
            { targetId: { contains: p.q, mode: "insensitive" } },
            { sourceIp: { contains: p.q } },
          ],
        }
      : {}),
  };
  const rows = await prisma.auditLog.findMany({
    where: { AND: [filter, before("at", decodeCursor(p.cursor))] },
    orderBy: [{ at: "desc" }, { id: "desc" }],
    take: limit + 1,
  });
  const { items, nextCursor } = page(rows, limit, (r) => r.at);
  return { items, nextCursor, total: p.cursor ? null : await prisma.auditLog.count({ where: filter }) };
}
