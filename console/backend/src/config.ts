import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var ${name}`);
  return v;
}

function optional(name: string, fallback: string): string {
  return process.env[name] ?? fallback;
}

function int(name: string, fallback: number, min: number, max: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < min || n > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return n;
}

/**
 * Shared secret for the gateway control API and the correlation engine.
 * `proxy/start-demo.sh` generates it into `proxy/.control-token`
 * (gitignored) and passes the same value to those services. The env var wins
 * when set, which is how a deployment injects it.
 *
 * Absent => empty string, and those services refuse privileged calls. That is
 * deliberate: response degrades to "detect but don't act" rather than falling
 * back to an unauthenticated control path.
 */
function controlToken(): string {
  const fromEnv = process.env.TRACE_CONTROL_TOKEN;
  if (fromEnv) return fromEnv.trim();
  try {
    return readFileSync(resolve(import.meta.dirname, "../../../proxy/.control-token"), "utf8").trim();
  } catch {
    return "";
  }
}

const production = process.env.NODE_ENV === "production";

/** The built console, when there is one. The backend serves it itself, so the
 *  console and its API share one origin and no cross-origin rule is needed. */
function staticDir(): string | null {
  const dir = resolve(optional("TRACE_STATIC_DIR", resolve(import.meta.dirname, "../../frontend/dist")));
  return existsSync(resolve(dir, "index.html")) ? dir : null;
}

export const config = {
  production,
  port: int("PORT", 4100, 1, 65535),
  // Loopback unless told otherwise: a console that can quarantine tools should
  // be put on a network on purpose, behind TLS, not by default.
  host: optional("TRACE_HOST", "127.0.0.1"),
  databaseUrl: required("DATABASE_URL"),
  session: {
    // `__Host-` makes the browser refuse the cookie unless it is Secure, has
    // Path=/ and no Domain, so a sibling subdomain can't plant one.
    secure: optional("TRACE_COOKIE_SECURE", production ? "true" : "false") === "true",
    idleMinutes: int("TRACE_SESSION_IDLE_MINUTES", 30, 1, 24 * 60),
    absoluteHours: int("TRACE_SESSION_MAX_HOURS", 12, 1, 24 * 30),
  },
  // Extra origins allowed to send state-changing requests, comma separated.
  // Empty is right for the normal deployment, where the console is served by
  // this backend (or by a dev server that proxies /api to it).
  allowedOrigins: optional("TRACE_ALLOWED_ORIGINS", "")
    .split(",")
    .map((s) => s.trim().replace(/\/$/, ""))
    .filter(Boolean),
  // Only set this when a reverse proxy really is in front: it decides whether
  // X-Forwarded-For is believed, and that address goes into the audit trail
  // and the rate limiter. Examples: "loopback", "1", "10.0.0.0/8".
  trustProxy: optional("TRACE_TRUST_PROXY", ""),
  staticDir: staticDir(),
  rateLimit: {
    perMinute: int("TRACE_RATE_LIMIT_PER_MINUTE", 600, 10, 100_000),
    writesPerMinute: int("TRACE_RATE_LIMIT_WRITES_PER_MINUTE", 120, 5, 100_000),
  },
  // TRACE's own Python services.
  trace: {
    scannerUrl: optional("TRACE_SCANNER_URL", "http://localhost:8100"),
    gatewayUrl: optional("TRACE_GATEWAY_URL", "http://localhost:9800/mcp"),
    detectionUrl: optional("TRACE_DETECTION_URL", "http://localhost:8200"),
    proxyControlUrl: optional("TRACE_PROXY_CONTROL_URL", "http://localhost:8300"),
    engineUrl: optional("TRACE_ENGINE_URL", "http://localhost:8400"),
    pentesterUrl: optional("TRACE_PENTESTER_URL", "http://localhost:8500"),
    // What the pentester should scan, as the pentester (a container) sees it:
    // the gateway via host.docker.internal, not localhost.
    pentestTargetUrl: optional("TRACE_PENTEST_TARGET_URL", "http://host.docker.internal:9800/mcp"),
    controlToken: controlToken(),
  },
};

export const SESSION_COOKIE = config.session.secure ? "__Host-trace_session" : "trace_session";
