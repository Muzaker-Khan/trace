// An OpenAI-compatible endpoint backed by the fallback chain.
//
// Anything that speaks the OpenAI chat-completions API — a local tool, a
// script, or later TRACE's own correlation engine reaching the host via
// host.docker.internal:4100 — can point at `/api/ai/v1` and get the configured
// provider fallback for free, without knowing which provider actually served
// the request. The administrator manages the chain in the console; consumers
// just see one stable endpoint.
//
// This is a machine API, not a browser one: it is authenticated with the
// shared control token (Bearer), not a cookie session, and so it sits on its
// own router outside the CSRF/cookie middleware. It only ever calls
// operator-configured providers, never a URL from the request body, so it is
// not an open proxy. Published on loopback by default like the rest of TRACE.

import { randomUUID } from "node:crypto";
import { Router, json, type Request, type Response, type NextFunction } from "express";

import { config } from "../config.ts";
import { loadChain, chatComplete, type ChatMessage, type Attempt } from "../lib/aiRouter.ts";
import { log } from "../lib/log.ts";
import { rateLimit } from "../middleware/security.ts";

export const aiRouter = Router();

// Modest cap: this is loopback and token-gated, but a runaway client shouldn't
// be able to fan out to paid providers without limit.
aiRouter.use(rateLimit({ perMinute: 120, key: (req) => `ai:${req.ip}` }));
aiRouter.use(json({ limit: "256kb" }));

// Bearer auth against the control token. With no token configured the endpoint
// is off (503) rather than open.
aiRouter.use((req: Request, res: Response, next: NextFunction) => {
  const token = config.trace.controlToken;
  if (!token) return res.status(503).json({ error: { message: "AI router is not configured (no control token)", type: "unavailable" } });
  const auth = req.headers.authorization ?? "";
  const presented = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (presented !== token) return res.status(401).json({ error: { message: "invalid or missing bearer token", type: "unauthorized" } });
  next();
});

aiRouter.get("/health", async (_req, res) => {
  const chain = await loadChain();
  res.json({ ok: true, providers: chain.length, models: chain.map((p) => p.model) });
});

// Lists the configured models, so an OpenAI client's model picker has something.
aiRouter.get("/v1/models", async (_req, res) => {
  const chain = await loadChain();
  const seen = new Set<string>();
  const data = chain
    .filter((p) => (seen.has(p.model) ? false : (seen.add(p.model), true)))
    .map((p) => ({ id: p.model, object: "model", owned_by: p.kind }));
  res.json({ object: "list", data });
});

aiRouter.post("/v1/chat/completions", async (req, res) => {
  const body = req.body as { messages?: unknown; model?: unknown; max_tokens?: unknown; temperature?: unknown; response_format?: { type?: string } };
  const messages = normalizeMessages(body.messages);
  if (!messages) return res.status(400).json({ error: { message: "messages must be a non-empty array of {role, content}", type: "invalid_request_error" } });

  const chain = await loadChain();
  try {
    const result = await chatComplete(chain, {
      messages,
      model: typeof body.model === "string" ? body.model : undefined,
      maxTokens: typeof body.max_tokens === "number" ? body.max_tokens : undefined,
      temperature: typeof body.temperature === "number" ? body.temperature : undefined,
      json: body.response_format?.type === "json_object",
    });
    res.json({
      id: `chatcmpl-${randomUUID()}`,
      object: "chat.completion",
      created: Math.floor(Date.now() / 1000),
      model: result.provider.model,
      choices: [{ index: 0, message: { role: "assistant", content: result.text }, finish_reason: "stop" }],
      usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
      // Which provider actually served this, and what the fallback did. Named
      // under an x_ key so an OpenAI client ignores it.
      x_trace: { provider: result.provider.label, kind: result.provider.kind, latency_ms: result.latencyMs, attempts: result.attempts.map(summarizeAttempt) },
    });
  } catch (e) {
    const attempts = (e as { attempts?: Attempt[] }).attempts;
    log.warn("ai router exhausted the chain", { error: e instanceof Error ? e.message : String(e), providers: chain.length });
    res.status(502).json({
      error: { message: e instanceof Error ? e.message : "no provider answered", type: "upstream_error" },
      ...(attempts ? { x_trace: { attempts: attempts.map(summarizeAttempt) } } : {}),
    });
  }
});

function normalizeMessages(raw: unknown): ChatMessage[] | null {
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const out: ChatMessage[] = [];
  for (const m of raw) {
    const role = (m as { role?: unknown }).role;
    const content = (m as { content?: unknown }).content;
    if ((role !== "system" && role !== "user" && role !== "assistant") || typeof content !== "string") return null;
    out.push({ role, content });
  }
  return out;
}

function summarizeAttempt(a: Attempt) {
  return { provider: a.label, ok: a.ok, ...(a.status ? { status: a.status } : {}), ...(a.skipped ? { skipped: a.skipped } : {}), ...(a.error ? { error: a.error } : {}) };
}
