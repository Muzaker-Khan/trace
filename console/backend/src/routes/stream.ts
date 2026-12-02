import { Router } from "express";

import { onChange, type Topic } from "../lib/bus.ts";
import { currentUser } from "../lib/session.ts";
import { requireAuth, requirePasswordChanged } from "../middleware/auth.ts";
import { hasPermission } from "../middleware/rbac.ts";

export const streamRouter = Router();

// Each account may hold a few of these open (a few tabs), not an unbounded
// number: every stream is a held connection.
const MAX_STREAMS_PER_USER = 6;
const open = new Map<string, number>();

/**
 * Server-sent events: "something changed" notices, so the console re-reads
 * what it is showing as soon as it changes instead of on a timer.
 *
 * The browser sends the session cookie with this request like any other, so
 * no token goes in the URL. Only topic names travel here; the data is fetched
 * through the normal permission-checked calls.
 */
streamRouter.get("/", requireAuth, requirePasswordChanged, (req, res) => {
  const user = req.user!;
  const count = open.get(user.sub) ?? 0;
  if (count >= MAX_STREAMS_PER_USER) {
    return res.status(429).json({ ok: false, error: "too many open consoles for this account", code: "rate_limited" });
  }
  open.set(user.sub, count + 1);

  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-store",
    Connection: "keep-alive",
    // Tells a reverse proxy (nginx) not to hold the events back in a buffer.
    "X-Accel-Buffering": "no",
  });
  res.write("retry: 5000\n\n");

  const allowed = (topic: Topic) => (topic === "admin" ? hasPermission(user.perms, "admin", "admin") : hasPermission(user.perms, "trace", "view"));
  // Bursts (a scenario writes a dozen events) become one notice per topic.
  const pending = new Set<Topic>();
  let flush: NodeJS.Timeout | null = null;
  const stop = onChange((topic) => {
    if (!allowed(topic)) return;
    pending.add(topic);
    flush ??= setTimeout(() => {
      flush = null;
      for (const t of pending) res.write(`event: change\ndata: ${t}\n\n`);
      pending.clear();
    }, 250);
  });

  // A comment line keeps idle proxies from closing the connection, and is
  // also when the session is re-checked: a stream must not outlive a
  // sign-out or a revoked session.
  const beat = setInterval(async () => {
    const still = await currentUser(req).catch(() => null);
    if (!still || still.sessionId !== user.sessionId) return res.end();
    res.write(": keep-alive\n\n");
  }, 25_000);

  req.on("close", () => {
    stop();
    clearInterval(beat);
    if (flush) clearTimeout(flush);
    const left = (open.get(user.sub) ?? 1) - 1;
    if (left <= 0) open.delete(user.sub);
    else open.set(user.sub, left);
  });
});
