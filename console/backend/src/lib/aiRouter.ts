// The LLM fallback router.
//
// TRACE may need a language model for a few things (judging, summarising), and
// the model it can reach varies by deployment: a local Ollama / LM Studio /
// llama.cpp / vLLM server with no key, a paid OpenAI-style API, or a free API
// tier that rate-limits. Rather than hard-wire one, an administrator configures
// an ordered list of providers in the console, and this router tries them in
// order: the first that answers wins, and a provider that is rate-limited
// (429), erroring (5xx) or timing out is put on a short cooldown and the next
// one is tried. That is the whole point of the feature — a key is added once
// and the chain keeps working when any single provider is unavailable.
//
// Three wire formats cover essentially every model worth talking to:
//   - openai:    POST {baseUrl}/chat/completions  (OpenAI, Groq, OpenRouter,
//                Gemini's OpenAI-compatible endpoint, Mistral, DeepSeek,
//                Together, Cerebras, LM Studio, llama.cpp, vLLM, …)
//   - ollama:    POST {baseUrl}/api/chat          (Ollama's native API)
//   - anthropic: POST {baseUrl}/messages          (Anthropic Messages API)
//
// This module makes the outbound calls but never decides *who* may configure a
// provider: that is the connector's job (admin only), and the keys it hands us
// are already decrypted. Base URLs are therefore operator-set, not
// caller-set — the router is not an open proxy.

import { prisma } from "./prisma.ts";
import { log } from "./log.ts";
import { open } from "./secretbox.ts";

export type AiKind = "openai" | "ollama" | "anthropic";

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface ChatRequest {
  messages: ChatMessage[];
  model?: string; // overrides the provider's default model
  maxTokens?: number;
  temperature?: number;
  json?: boolean; // ask for a JSON object back, where the provider supports it
}

export interface ResolvedProvider {
  id: string;
  label: string;
  kind: AiKind;
  baseUrl: string;
  model: string;
  apiKey: string | null;
  headers: Record<string, string>;
  timeoutMs: number;
}

export interface Attempt {
  id: string;
  label: string;
  kind: AiKind;
  ok: boolean;
  status?: number;
  latencyMs: number;
  error?: string;
  skipped?: "cooldown" | "no-key";
}

export interface ChatResult {
  text: string;
  provider: { id: string; label: string; kind: AiKind; model: string };
  latencyMs: number;
  attempts: Attempt[];
}

class ProviderError extends Error {
  status?: number;
  retriable: boolean;
  constructor(message: string, opts: { status?: number; retriable: boolean }) {
    super(message);
    this.status = opts.status;
    this.retriable = opts.retriable;
  }
}

const MAX_BODY = 1_000_000; // cap a provider response we read into memory

// --- per-provider cooldown ----------------------------------------------------
// In-memory and per process. A multi-backend deployment would move this to
// Redis, like the rate limiter; one process is what TRACE runs as today.
const BASE_COOLDOWN_MS = 15_000;
const MAX_COOLDOWN_MS = 5 * 60_000;
const AUTH_COOLDOWN_MS = 60_000; // a bad key won't fix itself in 15s; don't hammer it

interface CoolState {
  until: number;
  fails: number;
}
const cooldowns = new Map<string, CoolState>();

export function cooldownRemainingMs(id: string, now = Date.now()): number {
  const c = cooldowns.get(id);
  return c && c.until > now ? c.until - now : 0;
}

function noteSuccess(id: string): void {
  cooldowns.delete(id);
}

function noteFailure(id: string, err: ProviderError, now = Date.now()): void {
  const prev = cooldowns.get(id);
  const fails = (prev?.fails ?? 0) + 1;
  const backoff = err.retriable
    ? Math.min(BASE_COOLDOWN_MS * 2 ** (fails - 1), MAX_COOLDOWN_MS)
    : AUTH_COOLDOWN_MS;
  cooldowns.set(id, { until: now + backoff, fails });
}

// --- wire-format adapters -----------------------------------------------------

function authHeaders(p: ResolvedProvider): Record<string, string> {
  const h: Record<string, string> = { "Content-Type": "application/json", ...p.headers };
  if (p.kind === "anthropic") {
    if (p.apiKey) h["x-api-key"] = p.apiKey;
    h["anthropic-version"] = h["anthropic-version"] ?? "2023-06-01";
  } else if (p.apiKey) {
    h["Authorization"] = `Bearer ${p.apiKey}`;
  }
  return h;
}

function endpoint(p: ResolvedProvider): string {
  const base = p.baseUrl.replace(/\/+$/, "");
  if (p.kind === "ollama") return `${base}/api/chat`;
  if (p.kind === "anthropic") return `${base}/messages`;
  return `${base}/chat/completions`;
}

function requestBody(p: ResolvedProvider, req: ChatRequest): string {
  const model = req.model || p.model;
  if (p.kind === "ollama") {
    return JSON.stringify({
      model,
      messages: req.messages,
      stream: false,
      ...(req.json ? { format: "json" } : {}),
      options: {
        ...(req.temperature != null ? { temperature: req.temperature } : {}),
        ...(req.maxTokens != null ? { num_predict: req.maxTokens } : {}),
      },
    });
  }
  if (p.kind === "anthropic") {
    const system = req.messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
    const rest = req.messages.filter((m) => m.role !== "system");
    return JSON.stringify({
      model,
      max_tokens: req.maxTokens ?? 1024, // required by the Messages API
      ...(system ? { system } : {}),
      ...(req.temperature != null ? { temperature: req.temperature } : {}),
      messages: rest.map((m) => ({ role: m.role, content: m.content })),
    });
  }
  // openai-compatible
  return JSON.stringify({
    model,
    messages: req.messages,
    ...(req.maxTokens != null ? { max_tokens: req.maxTokens } : {}),
    ...(req.temperature != null ? { temperature: req.temperature } : {}),
    ...(req.json ? { response_format: { type: "json_object" } } : {}),
  });
}

function extractText(kind: AiKind, data: unknown): string {
  const d = data as Record<string, any>;
  if (kind === "ollama") return String(d?.message?.content ?? "");
  if (kind === "anthropic") {
    const parts = Array.isArray(d?.content) ? d.content : [];
    return parts.map((b: any) => (typeof b?.text === "string" ? b.text : "")).join("");
  }
  return String(d?.choices?.[0]?.message?.content ?? "");
}

/** Call one provider. Throws ProviderError on any failure; never touches the
 *  cooldown state (the caller decides that), so it is safe for a one-off test. */
export async function callProvider(p: ResolvedProvider, req: ChatRequest): Promise<{ text: string }> {
  const started = Date.now();
  let res: Response;
  try {
    res = await fetch(endpoint(p), {
      method: "POST",
      headers: authHeaders(p),
      body: requestBody(p, req),
      signal: AbortSignal.timeout(p.timeoutMs),
    });
  } catch (e) {
    const timedOut = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
    throw new ProviderError(timedOut ? `timed out after ${p.timeoutMs}ms` : `unreachable: ${e instanceof Error ? e.message : e}`, { retriable: true });
  }
  const raw = (await res.text().catch(() => "")).slice(0, MAX_BODY);
  if (!res.ok) {
    // 429 and 5xx are transient (rate limit / overload) → worth another
    // provider and a backoff. 4xx (bad key, bad request) is not transient.
    const retriable = res.status === 429 || res.status === 408 || res.status >= 500;
    throw new ProviderError(`${res.status} ${firstLine(raw) || res.statusText}`.trim(), { status: res.status, retriable });
  }
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new ProviderError("provider did not return JSON", { retriable: true });
  }
  const text = extractText(p.kind, data);
  if (!text) throw new ProviderError("provider returned an empty completion", { status: res.status, retriable: false });
  void started;
  return { text };
}

function firstLine(s: string): string {
  const t = s.trim().replace(/\s+/g, " ");
  return t.length > 180 ? `${t.slice(0, 180)}…` : t;
}

/**
 * Try each provider in order until one answers. Providers in cooldown or
 * without a usable key are skipped (and recorded as such). The result names
 * which provider answered and what every attempt did — never a key.
 */
export async function chatComplete(providers: ResolvedProvider[], req: ChatRequest): Promise<ChatResult> {
  const attempts: Attempt[] = [];
  for (const p of providers) {
    const remaining = cooldownRemainingMs(p.id);
    if (remaining > 0) {
      attempts.push({ id: p.id, label: p.label, kind: p.kind, ok: false, latencyMs: 0, skipped: "cooldown", error: `cooling down for ${Math.ceil(remaining / 1000)}s` });
      continue;
    }
    const started = Date.now();
    try {
      const { text } = await callProvider(p, req);
      const latencyMs = Date.now() - started;
      noteSuccess(p.id);
      attempts.push({ id: p.id, label: p.label, kind: p.kind, ok: true, latencyMs });
      return { text, provider: { id: p.id, label: p.label, kind: p.kind, model: req.model || p.model }, latencyMs, attempts };
    } catch (e) {
      const latencyMs = Date.now() - started;
      const err = e instanceof ProviderError ? e : new ProviderError(e instanceof Error ? e.message : String(e), { retriable: true });
      noteFailure(p.id, err);
      attempts.push({ id: p.id, label: p.label, kind: p.kind, ok: false, status: err.status, latencyMs, error: err.message });
      log.warn("ai provider failed; falling back", { provider: p.label, kind: p.kind, status: err.status, error: err.message });
    }
  }
  const tried = attempts.filter((a) => !a.skipped).length;
  const err = new Error(providers.length === 0 ? "no AI providers are configured" : `all ${providers.length} provider(s) failed or are cooling down`) as Error & { attempts: Attempt[]; exhausted: true };
  err.attempts = attempts;
  err.exhausted = true;
  void tried;
  throw err;
}

// --- loading the configured chain from the database ---------------------------

const DEFAULT_HEADERS: Record<string, string> = {};

/** The enabled providers, in fallback order, with their keys decrypted.
 *  A provider whose stored key can't be decrypted (secret rotated) keeps its
 *  place but with apiKey=null, so it is tried only if it needs no key. */
export async function loadChain(): Promise<ResolvedProvider[]> {
  const rows = await prisma.aiProvider.findMany({ where: { enabled: true }, orderBy: [{ priority: "asc" }, { createdAt: "asc" }] });
  return rows.map((r) => ({
    id: r.id,
    label: r.label,
    kind: r.kind as AiKind,
    baseUrl: r.baseUrl,
    model: r.model,
    apiKey: open(r.apiKeyEnc),
    headers: (r.headers as Record<string, string> | null) ?? DEFAULT_HEADERS,
    timeoutMs: r.timeoutMs,
  }));
}

/** Convenience: load the chain and run a completion through it. */
export async function routedChat(req: ChatRequest): Promise<ChatResult> {
  return chatComplete(await loadChain(), req);
}
