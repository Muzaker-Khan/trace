import { randomUUID } from "node:crypto";
import type { Request, Response, NextFunction } from "express";

import { config } from "../config.ts";
import { log } from "../lib/log.ts";

/**
 * Response headers that tell the browser what this console may do.
 *
 * Written out here instead of taken from a library so the whole policy is on
 * one screen. The Content-Security-Policy is the important one: the console
 * displays text that attackers wrote (tool descriptions, tool responses,
 * injected instructions), so if one of those strings ever reached the page as
 * markup, this is what stops it from running or phoning home.
 */
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  // React sets element styles through the DOM, which this allows; a style
  // attribute or <style> block arriving as markup is refused.
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

export function securityHeaders(req: Request, res: Response, next: NextFunction) {
  res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  if (config.session.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  // API answers carry security data and must not sit in a shared cache.
  if (req.path.startsWith("/api/")) res.setHeader("Cache-Control", "no-store");
  next();
}

/** Gives every request an id that appears in its log line and in the error
 *  body, so "it failed" from a user can be matched to the server's record. */
export function requestLog(req: Request, res: Response, next: NextFunction) {
  req.id = randomUUID();
  res.setHeader("X-Request-Id", req.id);
  const started = process.hrtime.bigint();
  res.on("finish", () => {
    if (req.path === "/healthz" || req.path === "/readyz") return;
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    const level = res.statusCode >= 500 ? "error" : res.statusCode >= 400 ? "warn" : "info";
    log[level]("request", {
      reqId: req.id,
      method: req.method,
      path: req.path, // never the query string or body
      status: res.statusCode,
      ms: Math.round(ms * 10) / 10,
      user: req.user?.email,
      ip: req.ip,
    });
  });
  next();
}

/**
 * Cross-site request forgery defence for a cookie session.
 *
 * The session cookie is SameSite=Strict, which already keeps other sites from
 * sending it. Two more checks so the defence doesn't rest on one browser
 * feature:
 *  - a state-changing request must carry `X-Trace-Request: 1`. A cross-site
 *    form can't set a custom header, and a cross-site script that tries makes
 *    the browser ask permission first (a CORS preflight), which this server
 *    never grants;
 *  - if the browser says where the request came from, that must be this
 *    console's own origin.
 */
export function csrfGuard(req: Request, res: Response, next: NextFunction) {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") return next();

  if (req.headers["x-trace-request"] !== "1") {
    return res.status(403).json({ ok: false, error: "missing X-Trace-Request header", code: "csrf" });
  }
  const origin = req.headers.origin;
  if (typeof origin === "string" && !originAllowed(origin, req)) {
    return res.status(403).json({ ok: false, error: "request came from another origin", code: "csrf" });
  }
  const site = req.headers["sec-fetch-site"];
  if (typeof site === "string" && site !== "same-origin" && site !== "none" && !(typeof origin === "string" && originAllowed(origin, req))) {
    return res.status(403).json({ ok: false, error: "request came from another site", code: "csrf" });
  }
  next();
}

function originAllowed(origin: string, req: Request): boolean {
  const clean = origin.replace(/\/$/, "");
  if (config.allowedOrigins.includes(clean)) return true;
  try {
    // Same origin: the page's host is the host this request was sent to.
    return new URL(clean).host === req.headers.host;
  } catch {
    return false;
  }
}

/**
 * Fixed-window rate limit, counted in memory.
 *
 * This protects one backend process. That is what TRACE runs as today; a
 * deployment with several backends behind a load balancer would need the
 * counters in Redis so the limit holds across them.
 */
export function rateLimit(opts: { perMinute: number; key: (req: Request) => string; only?: (req: Request) => boolean }) {
  const windows = new Map<string, { start: number; count: number }>();
  const sweeper = setInterval(() => {
    const cutoff = Date.now() - 60_000;
    for (const [k, w] of windows) if (w.start < cutoff) windows.delete(k);
  }, 60_000);
  sweeper.unref();

  return (req: Request, res: Response, next: NextFunction) => {
    if (opts.only && !opts.only(req)) return next();
    const now = Date.now();
    const k = opts.key(req);
    let w = windows.get(k);
    if (!w || now - w.start >= 60_000) {
      w = { start: now, count: 0 };
      windows.set(k, w);
    }
    w.count += 1;
    const remaining = Math.max(0, opts.perMinute - w.count);
    res.setHeader("RateLimit-Limit", String(opts.perMinute));
    res.setHeader("RateLimit-Remaining", String(remaining));
    if (w.count > opts.perMinute) {
      const retry = Math.ceil((w.start + 60_000 - now) / 1000);
      res.setHeader("Retry-After", String(retry));
      return res.status(429).json({ ok: false, error: `too many requests; retry in ${retry}s`, code: "rate_limited" });
    }
    next();
  };
}
