// Security tests against the running API, with no browser involved.
//
// The console hides controls a user may not use, but that is convenience: the
// rules live in the backend, so they are tested here by calling it directly,
// the way an attacker with a stolen or low-privilege session would.
//
// The suite starts its own backend on a spare port against the configured
// database, creates its own accounts and removes them afterwards.
//
//   npm test            (needs DATABASE_URL in .env and the database running)

import "dotenv/config";
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import { randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";

import { registry, READ_ONLY } from "../src/connectors/registry.ts";
import { prisma } from "../src/lib/prisma.ts";

const PORT = 4199;
const BASE = `http://127.0.0.1:${PORT}`;
const WRITES_PER_MINUTE = 1500;
const run = randomBytes(4).toString("hex");
const adminEmail = `test-admin-${run}@trace.test`;
const viewerEmail = `test-viewer-${run}@trace.test`;
const adminPassword = randomBytes(12).toString("base64url");
const viewerFirstPassword = randomBytes(12).toString("base64url");
const viewerPassword = randomBytes(12).toString("base64url");
// A known control token and encryption secret so the AI machine endpoint and
// provider-key sealing are deterministic in the test (no `.secret-key` file is
// written, and the bearer is a value we hold).
const aiControlToken = randomBytes(16).toString("hex");
const aiSecretKey = randomBytes(32).toString("base64");

let server: ChildProcess;

/** A client that keeps its session cookie, like a browser tab. */
class Client {
  cookie = "";

  async call(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
    const res = await fetch(`${BASE}${path}`, {
      method,
      headers: {
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(method !== "GET" ? { "X-Trace-Request": "1" } : {}),
        ...(this.cookie ? { Cookie: this.cookie } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const set = res.headers.getSetCookie?.() ?? [];
    for (const c of set) {
      const [pair] = c.split(";");
      this.cookie = pair.endsWith("=") ? "" : pair;
    }
    const json = (await res.json().catch(() => null)) as { ok?: boolean; error?: string; code?: string; result?: any; user?: any } | null;
    return { status: res.status, json, headers: res.headers, setCookie: set };
  }

  rpc(name: string, params?: unknown) {
    return this.call("POST", `/api/rpc/${name}`, { params });
  }

  login(email: string, password: string) {
    return this.call("POST", "/api/auth/login", { email, password });
  }
}

before(async () => {
  const adminRole = await prisma.role.findUniqueOrThrow({ where: { name: "admin" } });
  await prisma.user.create({
    data: { email: adminEmail, name: "Test Admin", passwordHash: await bcrypt.hash(adminPassword, 4), roleId: adminRole.id },
  });

  server = spawn(process.execPath, ["--experimental-strip-types", "src/index.ts"], {
    env: {
      ...process.env,
      PORT: String(PORT),
      TRACE_HOST: "127.0.0.1",
      TRACE_RATE_LIMIT_PER_MINUTE: "100000",
      TRACE_RATE_LIMIT_WRITES_PER_MINUTE: String(WRITES_PER_MINUTE),
      // Point the service URLs at a closed port: these tests are about the
      // API's own rules, and must not start scenarios or quarantine anything.
      TRACE_SCANNER_URL: "http://127.0.0.1:9",
      TRACE_DETECTION_URL: "http://127.0.0.1:9",
      TRACE_ENGINE_URL: "http://127.0.0.1:9",
      TRACE_PROXY_CONTROL_URL: "http://127.0.0.1:9",
      TRACE_PENTESTER_URL: "http://127.0.0.1:9",
      TRACE_GATEWAY_URL: "http://127.0.0.1:9/mcp",
      TRACE_CONTROL_TOKEN: aiControlToken,
      TRACE_SECRET_KEY: aiSecretKey,
    },
    stdio: "ignore",
  });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${BASE}/readyz`)).ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("backend did not start");
});

after(async () => {
  server?.kill();
  await prisma.user.deleteMany({ where: { email: { in: [adminEmail, viewerEmail] } } });
  // The suite's own sign-ins and refusals don't belong in the real audit trail.
  await prisma.auditLog.deleteMany({ where: { userEmail: { endsWith: `-${run}@trace.test` } } });
  await prisma.aiProvider.deleteMany({ where: { label: { contains: run } } });
  await prisma.$disconnect();
});

describe("browser defences", () => {
  test("every response carries the security headers", async () => {
    const res = await fetch(`${BASE}/api/auth/me`);
    const h = res.headers;
    assert.match(h.get("content-security-policy") ?? "", /default-src 'self'/);
    assert.match(h.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
    assert.doesNotMatch(h.get("content-security-policy") ?? "", /unsafe-inline|unsafe-eval/);
    assert.equal(h.get("x-content-type-options"), "nosniff");
    assert.equal(h.get("x-frame-options"), "DENY");
    assert.equal(h.get("referrer-policy"), "no-referrer");
    assert.equal(h.get("cache-control"), "no-store");
    assert.equal(h.get("x-powered-by"), null);
    assert.equal(h.get("access-control-allow-origin"), null, "no cross-origin access is granted");
  });

  test("a state-changing request without the custom header is refused", async () => {
    const res = await fetch(`${BASE}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: adminEmail, password: adminPassword }),
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("set-cookie"), null);
  });

  test("a request from another origin is refused even with the header", async () => {
    const c = new Client();
    const res = await c.call("POST", "/api/auth/login", { email: adminEmail, password: adminPassword }, { Origin: "https://evil.example" });
    assert.equal(res.status, 403);
    assert.equal(res.json?.code, "csrf");
    assert.equal(c.cookie, "");
  });

  test("path tricks under /assets can't read other files", async () => {
    for (const path of ["/assets/..%2f..%2fbackend%2f.env", "/assets/%2e%2e%2f%2e%2e%2fbackend%2f.env", "/assets/..%5c..%5cbackend%5c.env", "/assets/x.js%00.env", "/.env", "/package.json"]) {
      const res = await fetch(BASE + path, { headers: { "Accept-Encoding": "br" } });
      const body = await res.text();
      assert.doesNotMatch(body, /DATABASE_URL|"dependencies"/, path);
      // Either "no such thing" or the console's own page, never a file's contents.
      assert.ok(res.status === 404 || res.status === 400 || (res.headers.get("content-type") ?? "").startsWith("text/html"), path + " -> " + res.status);
    }
  });

  test("a cross-origin preflight is not granted", async () => {
    const res = await fetch(`${BASE}/api/rpc/getOverview`, {
      method: "OPTIONS",
      headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-trace-request,content-type" },
    });
    assert.equal(res.headers.get("access-control-allow-origin"), null);
    assert.equal(res.headers.get("access-control-allow-headers"), null);
  });
});

describe("sessions", () => {
  test("nothing works without signing in", async () => {
    const c = new Client();
    assert.equal((await c.rpc("getOverview")).status, 401);
    assert.equal((await c.rpc("listAudit")).status, 401);
    assert.equal((await c.call("GET", "/api/stream")).status, 401);
    assert.equal((await c.call("GET", "/api/auth/me")).status, 401);
  });

  test("wrong password and unknown account are indistinguishable", async () => {
    const c = new Client();
    const wrong = await c.login(adminEmail, "not-the-password-1");
    const unknown = await c.login(`nobody-${run}@trace.test`, "not-the-password-1");
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.deepEqual(wrong.json, unknown.json);
  });

  test("the session cookie is HttpOnly and SameSite=Strict, and no token is in the body", async () => {
    const c = new Client();
    const res = await c.login(adminEmail, adminPassword);
    assert.equal(res.status, 200);
    const cookie = res.setCookie.join("; ");
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Strict/);
    assert.match(cookie, /Path=\//);
    assert.equal(JSON.stringify(res.json).includes(c.cookie.split("=")[1]), false);
    assert.equal((res.json as any).token, undefined);
    assert.equal((await c.rpc("getAlertTrend", { hours: 24 })).status, 200);
  });

  test("signing out ends the session on the server, not just in the browser", async () => {
    const c = new Client();
    await c.login(adminEmail, adminPassword);
    const stolen = c.cookie;
    assert.equal((await c.call("POST", "/api/auth/logout")).status, 200);
    const replay = new Client();
    replay.cookie = stolen;
    assert.equal((await replay.rpc("getAlertTrend", { hours: 24 })).status, 401);
  });

  test("a forged or malformed cookie is refused", async () => {
    for (const value of ["trace_session=AAAA", `trace_session=${"A".repeat(5000)}`, "trace_session=", "trace_session=../../etc/passwd"]) {
      const c = new Client();
      c.cookie = value;
      assert.equal((await c.rpc("getAlertTrend", { hours: 24 })).status, 401, value.slice(0, 40));
    }
  });

  test("repeated failures lock that account-and-address pair", async () => {
    const c = new Client();
    const email = `lock-${run}@trace.test`;
    let last = 0;
    for (let i = 0; i < 6; i++) last = (await c.login(email, "wrong-password-xx")).status;
    assert.equal(last, 429);
  });
});

describe("access control", () => {
  const admin = new Client();
  const viewer = new Client();

  before(async () => {
    assert.equal((await admin.login(adminEmail, adminPassword)).status, 200);
    const roles = (await admin.rpc("listRoles")).json!.result.roles as Array<{ id: string; name: string }>;
    const l1 = roles.find((r) => r.name === "l1_analyst")!;
    const created = await admin.rpc("createUser", { email: viewerEmail, name: "Test Viewer", password: viewerFirstPassword, roleId: l1.id });
    assert.equal(created.status, 200, JSON.stringify(created.json));
  });

  test("a new account can do nothing until it replaces its first password", async () => {
    assert.equal((await viewer.login(viewerEmail, viewerFirstPassword)).status, 200);
    const blocked = await viewer.rpc("getAlertTrend", { hours: 24 });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.json?.code, "password_change_required");
    const weak = await viewer.call("POST", "/api/auth/password", { currentPassword: viewerFirstPassword, newPassword: "short" });
    assert.equal(weak.status, 400);
    const ok = await viewer.call("POST", "/api/auth/password", { currentPassword: viewerFirstPassword, newPassword: viewerPassword });
    assert.equal(ok.status, 200);
    assert.equal((await viewer.rpc("getAlertTrend", { hours: 24 })).status, 200);
  });

  test("a view-only account is refused every call above its role", async () => {
    const minimal: Record<string, unknown> = {
      updateIncident: { id: "x", status: "resolved" },
      addIncidentNote: { id: "x", body: "note" },
      runScenario: { name: "prompt_injection_exfil" },
      quarantineTools: { tools: ["send_email"], reason: "test" },
      gateBlock: { kind: "tool", value: "send_email", reason: "test" },
      gateRelease: { kind: "tool", value: "send_email" },
      releaseQuarantine: { tools: ["send_email"] },
      startLiveStream: { rate: 500 },
      runBenchmark: { preset: "smoke" },
      killEngineWorker: {},
      createUser: { email: `x-${run}@trace.test`, name: "x", password: "long-enough-password", roleId: "x" },
      updateUserRole: { userId: "x", roleId: "x" },
      setUserDisabled: { userId: "x", disabled: true },
      resetUserPassword: { userId: "x", password: "long-enough-password" },
      revokeSession: { sessionId: "x" },
    };
    for (const [name, entry] of Object.entries(registry)) {
      const allowed = entry.module === "trace" && entry.action === "view";
      if (allowed) continue;
      const res = await viewer.rpc(name, minimal[name] ?? {});
      assert.equal(res.status, 403, `${name} must be refused for a view-only account (got ${res.status})`);
    }
  });

  test("each refusal is written to the audit trail", async () => {
    const audit = await admin.rpc("listAudit", { q: viewerEmail, outcomes: ["denied"], limit: 100 });
    const targets = new Set((audit.json!.result.items as Array<{ action: string; targetId: string }>).filter((e) => e.action === "rbac.denied").map((e) => e.targetId));
    assert.ok(targets.has("admin:admin"));
    assert.ok(targets.has("trace:escalate"));
  });

  test("passwords never reach the audit trail", async () => {
    const audit = await admin.rpc("listAudit", { q: "createUser", limit: 20 });
    const text = JSON.stringify(audit.json!.result.items);
    assert.equal(text.includes(viewerFirstPassword), false);
    assert.match(text, /not recorded/);
  });

  test("changing a role takes effect at once", async () => {
    const users = (await admin.rpc("listUsers")).json!.result.users as Array<{ id: string; email: string }>;
    const roles = (await admin.rpc("listRoles")).json!.result.roles as Array<{ id: string; name: string }>;
    const id = users.find((u) => u.email === viewerEmail)!.id;
    const l2 = roles.find((r) => r.name === "l2_analyst")!;
    assert.equal((await admin.rpc("updateUserRole", { userId: id, roleId: l2.id })).status, 200);
    // The old session is gone; a new sign-in carries the new role and nothing more.
    assert.equal((await viewer.rpc("getAlertTrend", { hours: 24 })).status, 401);
    assert.equal((await viewer.login(viewerEmail, viewerPassword)).status, 200);
    assert.equal((await viewer.rpc("listUsers")).status, 403);
    assert.notEqual((await viewer.rpc("updateIncident", { id: "nonexistent", status: "resolved" })).status, 403);
  });

  test("disabling an account ends its sessions and blocks sign-in", async () => {
    const users = (await admin.rpc("listUsers")).json!.result.users as Array<{ id: string; email: string }>;
    const id = users.find((u) => u.email === viewerEmail)!.id;
    assert.equal((await admin.rpc("setUserDisabled", { userId: id, disabled: true })).status, 200);
    assert.equal((await viewer.rpc("getAlertTrend", { hours: 24 })).status, 401);
    assert.equal((await viewer.login(viewerEmail, viewerPassword)).status, 401);
  });

  test("an administrator can't disable themselves", async () => {
    const users = (await admin.rpc("listUsers")).json!.result.users as Array<{ id: string; email: string }>;
    const me = users.find((u) => u.email === adminEmail)!.id;
    assert.equal((await admin.rpc("setUserDisabled", { userId: me, disabled: true })).status, 400);
  });
});

describe("AI provider fallback", () => {
  const admin = new Client();
  // A fake OpenAI-compatible provider the router can actually reach, so the
  // fallback and key handling are tested end to end, not mocked.
  let fake: Server;
  let fakeUrl = "";
  let fakeHits = 0;
  const secretKey = `sk-${run}-abcdEFGH1234`; // a key we will prove never leaks
  let liveId = "";
  let deadId = "";

  before(async () => {
    assert.equal((await admin.login(adminEmail, adminPassword)).status, 200);
    fake = createServer((req, res) => {
      if (req.method === "POST" && req.url === "/v1/chat/completions") {
        fakeHits += 1;
        const auth = req.headers.authorization ?? "";
        res.setHeader("Content-Type", "application/json");
        // Echo "pong" only when the saved key was decrypted and sent.
        res.end(JSON.stringify({ choices: [{ message: { role: "assistant", content: auth === `Bearer ${secretKey}` ? "pong" : "no-key" } }] }));
      } else {
        res.statusCode = 404;
        res.end("nope");
      }
    });
    await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
    fakeUrl = `http://127.0.0.1:${(fake.address() as { port: number }).port}/v1`;
  });

  after(() => fake?.close());

  test("a provider is created and its key is sealed, never returned", async () => {
    const created = await admin.rpc("createAiProvider", { label: `${run}-live`, kind: "openai", baseUrl: fakeUrl, model: "test-model", apiKey: secretKey });
    assert.equal(created.status, 200, JSON.stringify(created.json));
    liveId = created.json!.result.id;

    const list = await admin.rpc("listAiProviders");
    assert.equal(JSON.stringify(list.json!.result).includes(secretKey), false, "the raw key must never be returned to the browser");
    const row = (list.json!.result.providers as Array<any>).find((p) => p.id === liveId);
    assert.equal(row.hasKey, true);
    assert.match(row.keyHint, /1234$/);
    assert.equal(row.baseUrl, fakeUrl);
  });

  test("the key is never written to the audit trail", async () => {
    const audit = await admin.rpc("listAudit", { q: "createAiProvider", limit: 20 });
    const text = JSON.stringify(audit.json!.result.items);
    assert.equal(text.includes(secretKey), false);
    assert.match(text, /not recorded/);
  });

  test("getAiStatus is a light summary with no base URLs or keys", async () => {
    const res = await admin.rpc("getAiStatus");
    assert.equal(res.status, 200);
    const body = JSON.stringify(res.json!.result);
    assert.equal(body.includes(secretKey), false);
    assert.equal(body.includes(fakeUrl), false);
    assert.ok((res.json!.result.providers as Array<any>).some((p) => p.id === liveId));
  });

  test("a dead provider is tried first, then the chain falls through to the live one", async () => {
    const dead = await admin.rpc("createAiProvider", { label: `${run}-dead`, kind: "openai", baseUrl: "http://127.0.0.1:9/v1", model: "x", apiKey: "sk-dead" });
    assert.equal(dead.status, 200);
    deadId = dead.json!.result.id;
    // Order dead ahead of live; include any other rows so the set is complete.
    const all = ((await admin.rpc("listAiProviders")).json!.result.providers as Array<{ id: string }>).map((p) => p.id);
    const others = all.filter((id) => id !== deadId && id !== liveId);
    assert.equal((await admin.rpc("reorderAiProviders", { ids: [deadId, liveId, ...others] })).status, 200);

    const before = fakeHits;
    const res = await fetch(`${BASE}/api/ai/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aiControlToken}` },
      body: JSON.stringify({ messages: [{ role: "user", content: "ping" }] }),
    });
    assert.equal(res.status, 200, await res.clone().text());
    const json = (await res.json()) as any;
    assert.equal(json.choices[0].message.content, "pong", "the live provider's saved key was decrypted and used");
    assert.equal(fakeHits, before + 1);
    assert.equal(json.x_trace.provider, `${run}-live`);
    assert.equal(json.x_trace.attempts[0].ok, false, "the dead provider failed first");
  });

  test("the machine endpoint refuses a missing or wrong bearer token", async () => {
    const body = JSON.stringify({ messages: [{ role: "user", content: "x" }] });
    const none = await fetch(`${BASE}/api/ai/v1/chat/completions`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    assert.equal(none.status, 401);
    const wrong = await fetch(`${BASE}/api/ai/v1/chat/completions`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer nope" }, body });
    assert.equal(wrong.status, 401);
  });

  test("testAiProvider reports reachability without exposing the key", async () => {
    const ok = await admin.rpc("testAiProvider", { id: liveId });
    assert.equal(ok.status, 200);
    assert.equal(ok.json!.result.ok, true);
    assert.equal(JSON.stringify(ok.json!.result).includes(secretKey), false);
    const bad = await admin.rpc("testAiProvider", { id: deadId });
    assert.equal(bad.json!.result.ok, false);
  });

  test("providers can be deleted", async () => {
    assert.equal((await admin.rpc("deleteAiProvider", { id: deadId })).status, 200);
    assert.equal((await admin.rpc("deleteAiProvider", { id: liveId })).status, 200);
  });
});

describe("input handling", () => {
  const admin = new Client();
  before(async () => {
    assert.equal((await admin.login(adminEmail, adminPassword)).status, 200);
  });

  test("names that aren't calls are refused, including inherited object names", async () => {
    for (const name of ["nope", "__proto__", "constructor", "toString", "hasOwnProperty", "getOverview%2F..", "listUsers;drop"]) {
      const res = await admin.call("POST", `/api/rpc/${name}`, { params: {} });
      assert.equal(res.status, 404, name);
    }
  });

  test("hostile parameters are rejected as bad requests, never as server errors", async () => {
    const hostile: unknown[] = [
      null, 0, -1, 1e308, "", "x".repeat(10_000), "' OR 1=1 --", "\u0000", "../../../etc/passwd", "<script>alert(1)</script>", "${7*7}", "{{7*7}}",
      [], [[]], {}, { $gt: "" }, { __proto__: { admin: true } }, { constructor: { prototype: { admin: true } } }, true,
    ];
    const keys = ["id", "cursor", "limit", "q", "scope", "kinds", "severities", "since", "hours", "status", "statuses", "name", "tools", "kind", "value", "userId", "roleId", "sessionId", "outcomes", "extra"];
    let sent = 0;
    for (const name of Object.keys(registry)) {
      // Calls that would change real state are fuzzed only with input that
      // can't pass validation, which every case below guarantees via "extra".
      for (const value of hostile) {
        const key = keys[sent % keys.length];
        const params = READ_ONLY.has(name) ? { [key]: value } : { [key]: value, extra: value };
        const res = await admin.rpc(name, params);
        sent += 1;
        assert.ok(res.status < 500 || res.status === 502, `${name} with ${key}=${JSON.stringify(value)?.slice(0, 40)} returned ${res.status}`);
        if (!READ_ONLY.has(name)) assert.equal(res.status, 400, `${name} must reject an unknown field`);
      }
    }
    assert.ok(sent > 500);
  });

  test("search text is treated as text", async () => {
    for (const q of ["%", "_", "' OR '1'='1", "\\", "a%' --", "😀"]) {
      const res = await admin.rpc("listEvents", { q, scope: "all", limit: 5 });
      assert.equal(res.status, 200, q);
    }
  });

  test("malformed and oversized bodies are refused", async () => {
    assert.equal((await admin.call("POST", "/api/rpc/getOverview", "{not json")).status, 400);
    assert.equal((await admin.call("POST", "/api/rpc/listEvents", JSON.stringify({ params: { q: "a".repeat(100_000) } }))).status, 413);
  });

  test("a tampered cursor is refused", async () => {
    for (const cursor of ["AAAA", Buffer.from("abc.def").toString("base64url"), Buffer.from("1.' OR 1=1").toString("base64url")]) {
      assert.equal((await admin.rpc("listEvents", { cursor })).status, 400, cursor);
    }
  });

  test("errors don't leak internals", async () => {
    const res = await admin.rpc("getEvent", { id: "does-not-exist" });
    assert.equal(res.status, 404);
    assert.doesNotMatch(JSON.stringify(res.json), /prisma|postgres|stack|node_modules|\.ts/i);
  });
});

describe("paging", () => {
  const admin = new Client();
  before(async () => {
    assert.equal((await admin.login(adminEmail, adminPassword)).status, 200);
  });

  for (const [name, params, timeField] of [
    ["listEvents", { scope: "all" }, "occurredAt"],
    ["listAudit", {}, "at"],
  ] as const) {
    test(`${name}: pages are newest-first, never repeat a row and end`, async () => {
      const seen = new Set<string>();
      let cursor: string | undefined;
      let previous = Infinity;
      let total: number | null = null;
      for (let pageNo = 0; pageNo < 40; pageNo++) {
        const res = await admin.rpc(name, { ...params, limit: 7, ...(cursor ? { cursor } : {}) });
        assert.equal(res.status, 200);
        const { items, nextCursor, total: t } = res.json!.result as { items: Array<Record<string, string>>; nextCursor: string | null; total: number | null };
        if (pageNo === 0) total = t;
        else assert.equal(t, null, "the count is sent with the first page only");
        assert.ok(items.length <= 7);
        for (const item of items) {
          assert.equal(seen.has(item.id), false, "a row appeared twice");
          seen.add(item.id);
          const at = new Date(item[timeField]).getTime();
          assert.ok(at <= previous, "rows must be newest first");
          previous = at;
        }
        if (!nextCursor) {
          // The audit trail grows while this test runs (its own sign-ins), so
          // only an upper bound is exact there.
          if (name === "listEvents") assert.equal(seen.size, total);
          return;
        }
        cursor = nextCursor;
      }
    });
  }

  test("the page size is capped", async () => {
    assert.equal((await admin.rpc("listEvents", { limit: 101 })).status, 400);
    assert.equal((await admin.rpc("listEvents", { limit: 0 })).status, 400);
  });
});

// Last, because it exhausts the write allowance for this address.
describe("rate limiting", () => {
  test("a flood of writes is cut off with 429 and a Retry-After", async () => {
    const c = new Client();
    let limited: Response | null = null;
    for (let i = 0; i < WRITES_PER_MINUTE + 50 && !limited; i += 50) {
      const batch = await Promise.all(
        Array.from({ length: 50 }, () =>
          fetch(`${BASE}/api/auth/logout`, { method: "POST", headers: { "X-Trace-Request": "1", Cookie: c.cookie } })
        )
      );
      limited = batch.find((r) => r.status === 429) ?? null;
    }
    assert.ok(limited, "the limit was never reached");
    assert.ok(Number(limited.headers.get("retry-after")) > 0);
  });
});
