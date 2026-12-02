import "dotenv/config";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import express from "express";

import { config } from "./config.ts";
import { startIncidentSync } from "./connectors/trace.ts";
import { HttpError } from "./lib/errors.ts";
import { log } from "./lib/log.ts";
import { prisma } from "./lib/prisma.ts";
import { startSessionSweeper } from "./lib/session.ts";
import { csrfGuard, rateLimit, requestLog, securityHeaders } from "./middleware/security.ts";
import { aiRouter } from "./routes/ai.ts";
import { authRouter } from "./routes/auth.ts";
import { rpcRouter } from "./routes/rpc.ts";
import { streamRouter } from "./routes/stream.ts";

const app = express();
app.disable("x-powered-by");
if (config.trustProxy) {
  app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);
}

app.use(requestLog);
app.use(securityHeaders);

// Liveness: the process is up. Readiness: it can also reach its database, so
// it is safe to send it traffic. Neither says anything else about the system.
app.get("/healthz", (_req, res) => res.json({ ok: true }));
app.get("/readyz", async (_req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.json({ ok: true });
  } catch {
    res.status(503).json({ ok: false, error: "database unreachable" });
  }
});

// The OpenAI-compatible machine endpoint. Mounted before the cookie/CSRF `api`
// router and on its own path so it authenticates by bearer token, not a
// browser session. It brings its own body parser and rate limit.
app.use("/api/ai", aiRouter);

const api = express.Router();
api.use(rateLimit({ perMinute: config.rateLimit.perMinute, key: (req) => `ip:${req.ip}` }));
api.use(csrfGuard);
api.use(
  rateLimit({
    perMinute: config.rateLimit.writesPerMinute,
    key: (req) => `w:${req.ip}`,
    // Everything that isn't a plain read: sign-in attempts and calls that change state.
    only: (req) => req.method !== "GET" && !/^\/rpc\/(get|list)/.test(req.path),
  })
);
// Requests are small JSON objects. A tight limit keeps a large body from
// being parsed at all.
api.use(express.json({ limit: "64kb" }));
api.use("/auth", authRouter);
api.use("/rpc", rpcRouter);
api.use("/stream", streamRouter);
api.use((_req, res) => res.status(404).json({ ok: false, error: "not found", code: "not_found" }));
app.use("/api", api);

// The built console, served from the same origin as its API.
if (config.staticDir) {
  const dir = config.staticDir;
  // Scripts and stylesheets are compressed once, at build time
  // (frontend/scripts/compress.mjs). Serve the smallest copy the browser
  // accepts. The name pattern admits only a plain file name, so the request
  // can't reach outside the assets directory.
  app.get(/^\/assets\/([A-Za-z0-9._-]+\.(js|css))$/, (req, res, next) => {
    const accepts = String(req.headers["accept-encoding"] ?? "");
    const encoding = /\bbr\b/.test(accepts) ? "br" : /\bgzip\b/.test(accepts) ? "gz" : null;
    const file = resolve(dir, "assets", `${req.params[0]}.${encoding}`);
    if (!encoding || !existsSync(file)) return next();
    res.setHeader("Content-Encoding", encoding === "br" ? "br" : "gzip");
    res.setHeader("Content-Type", req.params[1] === "js" ? "text/javascript; charset=utf-8" : "text/css; charset=utf-8");
    res.setHeader("Vary", "Accept-Encoding");
    res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
    res.sendFile(file);
  });
  app.use(
    express.static(dir, {
      index: false,
      setHeaders: (res, path) => {
        // Build output under /assets has a content hash in its name.
        res.setHeader("Cache-Control", path.includes(`${resolve(dir, "assets")}`) ? "public, max-age=31536000, immutable" : "no-cache");
      },
    })
  );
  app.get(/^(?!\/api\/).*/, (_req, res) => {
    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(resolve(dir, "index.html"));
  });
}

app.use((err: unknown, req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof HttpError) {
    return res.status(err.status).json({ ok: false, error: err.message, code: err.code });
  }
  // body-parser's own errors (malformed JSON, body too large) carry a status.
  const status = (err as { status?: number; statusCode?: number })?.status ?? (err as { statusCode?: number })?.statusCode;
  if (typeof status === "number" && status >= 400 && status < 500) {
    return res.status(status).json({ ok: false, error: status === 413 ? "request too large" : "malformed request", code: "bad_request" });
  }
  // Anything else is a bug or an outage. The caller gets an id to quote, not
  // the message: internal errors can name tables, paths and hosts.
  log.error("unhandled error", { reqId: req.id, path: req.path, err });
  res.status(500).json({ ok: false, error: "internal error", code: "internal", requestId: req.id });
});

const server = app.listen(config.port, config.host, () => {
  log.info("TRACE backend listening", {
    host: config.host,
    port: config.port,
    console: config.staticDir ? "served from this process" : "not built (use the dev server)",
    secureCookies: config.session.secure,
    controlToken: config.trace.controlToken ? "configured" : "missing — response actions will be refused",
  });
});
// Slow or idle clients can't hold sockets open indefinitely.
server.headersTimeout = 15_000;
server.requestTimeout = 130_000; // a scenario run through the gateway can take two minutes
server.keepAliveTimeout = 65_000;

const sync = startIncidentSync();
const sweeper = startSessionSweeper();

// On a stop signal: take no new connections, let requests in flight finish,
// then close the database pool. A hard deadline covers anything that hangs.
let stopping = false;
async function shutdown(signal: string) {
  if (stopping) return;
  stopping = true;
  log.info("shutting down", { signal });
  sync.stop();
  clearInterval(sweeper);
  const deadline = setTimeout(() => {
    log.error("shutdown deadline reached; exiting with requests in flight");
    process.exit(1);
  }, 10_000);
  deadline.unref();
  server.close(async () => {
    await prisma.$disconnect().catch(() => {});
    process.exit(0);
  });
  // Event streams never finish on their own; closing idle and held
  // connections lets server.close() complete.
  server.closeIdleConnections();
  setTimeout(() => server.closeAllConnections(), 3_000).unref();
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("unhandledRejection", (err) => log.error("unhandled rejection", { err }));
