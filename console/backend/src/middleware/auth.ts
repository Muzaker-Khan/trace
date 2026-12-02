import type { Request, Response, NextFunction } from "express";

import { currentUser, type SessionUser } from "../lib/session.ts";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: SessionUser;
      id?: string;
    }
  }
}

export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const user = await currentUser(req);
  if (!user) {
    return res.status(401).json({ ok: false, error: "not signed in", code: "unauthenticated" });
  }
  req.user = user;
  next();
}

/** For everything except the account's own endpoints: an account that still
 *  has its first, administrator-set password may do nothing until it has
 *  chosen its own. */
export function requirePasswordChanged(req: Request, res: Response, next: NextFunction) {
  if (req.user?.mustChangePassword) {
    return res.status(403).json({ ok: false, error: "choose a new password first", code: "password_change_required" });
  }
  next();
}
