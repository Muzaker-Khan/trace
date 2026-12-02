import { Router } from "express";
import bcrypt from "bcryptjs";

import { audit, clientIp } from "../lib/audit.ts";
import { badRequest } from "../lib/errors.ts";
import { checkThrottle, recordFailure, recordSuccess } from "../lib/loginThrottle.ts";
import { prisma } from "../lib/prisma.ts";
import { endSession, endSessionsOf, startSession } from "../lib/session.ts";
import { email as emailShape, obj, password as passwordShape, str } from "../lib/validate.ts";
import { requireAuth } from "../middleware/auth.ts";

export const authRouter = Router();
export const BCRYPT_COST = 12;

const loginBody = obj({ email: emailShape, password: str({ min: 1, max: 128 }) });
const passwordBody = obj({ currentPassword: str({ min: 1, max: 128 }), newPassword: passwordShape });

// A real bcrypt hash of a random string nobody knows. Comparing against it
// when the account doesn't exist makes "no such user" take as long as "wrong
// password", so response time doesn't reveal which emails are real.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomUUID(), BCRYPT_COST);

authRouter.post("/login", async (req, res) => {
  const { email, password } = loginBody(req.body, "body");

  const ip = clientIp(req);
  const throttle = checkThrottle(ip, email);
  if (throttle.blocked) {
    await audit({
      action: "auth.login.throttled",
      userEmail: email,
      outcome: "denied",
      detail: { retryAfterSeconds: throttle.retryAfterSeconds },
      req,
    });
    res.setHeader("Retry-After", String(throttle.retryAfterSeconds));
    return res.status(429).json({
      ok: false,
      error: `too many failed attempts; retry in ${throttle.retryAfterSeconds}s`,
      code: "rate_limited",
    });
  }

  const user = await prisma.user.findUnique({
    where: { email: email.toLowerCase() },
    include: { role: { include: { permissions: true } } },
  });
  const passwordOk = await bcrypt.compare(password, user?.passwordHash ?? DUMMY_HASH);

  if (!user || !passwordOk || user.disabledAt) {
    const after = recordFailure(ip, email);
    await audit({
      action: "auth.login.failed",
      userEmail: email,
      outcome: "denied",
      // Never record the attempted password, not even hashed.
      detail: {
        reason: !user ? "unknown_user" : !passwordOk ? "bad_password" : "account_disabled",
        remainingAttempts: after.remainingAttempts,
      },
      req,
    });
    // One message for every cause: don't reveal whether the account exists.
    return res.status(401).json({ ok: false, error: "invalid credentials", code: "invalid_credentials" });
  }

  recordSuccess(ip, email);
  // A fresh token on every sign-in. Whatever session the browser arrived with
  // is ended on the server first, so a token planted before sign-in, or left
  // by the previous user of this browser, is worthless afterwards.
  await endSession(req, res);
  await startSession(user.id, req, res);
  await audit({ action: "auth.login.success", userId: user.id, userEmail: user.email, detail: { role: user.role.name }, req });

  res.json({ ok: true, user: publicUser(user) });
});

authRouter.post("/logout", async (req, res) => {
  await endSession(req, res);
  res.json({ ok: true });
});

// The console asks this on load instead of trusting anything it stored.
authRouter.get("/me", requireAuth, async (req, res) => {
  const u = req.user!;
  res.json({
    ok: true,
    user: { id: u.sub, email: u.email, name: u.name, role: u.role, perms: u.perms, mustChangePassword: u.mustChangePassword },
  });
});

authRouter.post("/password", requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = passwordBody(req.body, "body");
  const user = await prisma.user.findUniqueOrThrow({ where: { id: req.user!.sub } });

  if (!(await bcrypt.compare(currentPassword, user.passwordHash))) {
    await audit({ action: "auth.password.change", userId: user.id, userEmail: user.email, outcome: "denied", detail: { reason: "bad_current_password" }, req });
    throw badRequest("current password is wrong");
  }
  if (newPassword === currentPassword) throw badRequest("the new password must differ from the current one");

  await prisma.user.update({
    where: { id: user.id },
    data: { passwordHash: await bcrypt.hash(newPassword, BCRYPT_COST), mustChangePassword: false },
  });
  // Whoever else was signed in as this account is signed out: a password
  // change is what someone does when they think the old one leaked.
  const ended = await endSessionsOf(user.id, req.user!.sessionId);
  await audit({ action: "auth.password.change", userId: user.id, userEmail: user.email, detail: { otherSessionsEnded: ended }, req });
  res.json({ ok: true, otherSessionsEnded: ended });
});

function publicUser(user: { id: string; email: string; name: string; mustChangePassword: boolean; role: { name: string; permissions: Array<{ module: string; action: string }> } }) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role.name,
    perms: user.role.permissions.map((p) => `${p.module}:${p.action}`),
    mustChangePassword: user.mustChangePassword,
  };
}
