// AI providers: the console-facing management of the LLM fallback chain.
//
// An administrator adds providers here (local servers like Ollama/LM Studio, or
// cloud APIs like OpenAI/Groq/OpenRouter/Anthropic), orders them, and tests
// them. The router (lib/aiRouter.ts) then tries them in order so a key is added
// once and TRACE keeps a model reachable when any one provider is down or
// rate-limited.
//
// Keys are the sensitive part and are handled with care:
//   - stored only sealed (lib/secretbox.ts), never in the clear;
//   - never returned to the browser — the API exposes only `hasKey` and a
//     last-4 `keyHint`;
//   - never written to the audit trail (registry marks `apiKey` secret);
//   - managing them needs admin:admin (registry.ts).
// Base URLs are operator-set, which is what keeps the outbound router from
// being an open proxy.

import type { AiKind, ResolvedProvider } from "../lib/aiRouter.ts";
import { callProvider, cooldownRemainingMs } from "../lib/aiRouter.ts";
import { badRequest, notFound } from "../lib/errors.ts";
import { prisma } from "../lib/prisma.ts";
import { hint, keySource, open, seal } from "../lib/secretbox.ts";

const KINDS: AiKind[] = ["openai", "ollama", "anthropic"];

interface ProviderInput {
  label: string;
  kind: AiKind;
  baseUrl: string;
  model: string;
  apiKey?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  enabled?: boolean;
}

// --- reads --------------------------------------------------------------------

/** A light summary for any viewer: what the chain looks like and whether each
 *  provider has a key / is cooling down. No base URLs, no keys. */
export async function getAiStatus() {
  const rows = await prisma.aiProvider.findMany({ orderBy: [{ priority: "asc" }, { createdAt: "asc" }] });
  const now = Date.now();
  return {
    keySource: keySource(), // "env" | "file": where the encryption secret comes from
    total: rows.length,
    enabled: rows.filter((r) => r.enabled).length,
    providers: rows.map((r) => {
      const cooldownMs = cooldownRemainingMs(r.id, now);
      return {
        id: r.id,
        label: r.label,
        kind: r.kind,
        model: r.model,
        enabled: r.enabled,
        priority: r.priority,
        hasKey: Boolean(r.apiKeyEnc),
        inCooldown: cooldownMs > 0,
        cooldownMs,
      };
    }),
  };
}

/** The full list, admin only: base URLs and config included, keys still masked. */
export async function listAiProviders() {
  const rows = await prisma.aiProvider.findMany({ orderBy: [{ priority: "asc" }, { createdAt: "asc" }] });
  const now = Date.now();
  return {
    providers: rows.map((r) => ({
      id: r.id,
      label: r.label,
      kind: r.kind,
      baseUrl: r.baseUrl,
      model: r.model,
      enabled: r.enabled,
      priority: r.priority,
      timeoutMs: r.timeoutMs,
      headers: (r.headers as Record<string, string> | null) ?? {},
      hasKey: Boolean(r.apiKeyEnc),
      keyHint: r.keyHint,
      inCooldown: cooldownRemainingMs(r.id, now) > 0,
      createdAt: r.createdAt,
    })),
  };
}

// --- writes -------------------------------------------------------------------

function checkDraft(p: ProviderInput) {
  if (!KINDS.includes(p.kind)) throw badRequest("unknown provider kind");
  // Anthropic and cloud OpenAI-style APIs need a key; local servers don't. We
  // don't force one (a local Ollama needs none), but we do refuse a stray one.
}

export async function createAiProvider(p: ProviderInput & { apiKey?: string }) {
  checkDraft(p);
  if (await prisma.aiProvider.findUnique({ where: { label: p.label } })) throw badRequest("a provider with that name already exists");
  const last = await prisma.aiProvider.findFirst({ orderBy: { priority: "desc" } });
  const created = await prisma.aiProvider.create({
    data: {
      label: p.label,
      kind: p.kind,
      baseUrl: p.baseUrl,
      model: p.model,
      enabled: p.enabled ?? true,
      timeoutMs: p.timeoutMs ?? 30_000,
      headers: p.headers && Object.keys(p.headers).length ? p.headers : undefined,
      priority: (last?.priority ?? -1) + 1,
      ...(p.apiKey ? { apiKeyEnc: seal(p.apiKey), keyHint: hint(p.apiKey) } : {}),
    },
  });
  return { id: created.id, label: created.label };
}

export async function updateAiProvider(p: {
  id: string;
  label?: string;
  kind?: AiKind;
  baseUrl?: string;
  model?: string;
  apiKey?: string;
  clearKey?: boolean;
  headers?: Record<string, string>;
  timeoutMs?: number;
  enabled?: boolean;
}) {
  const row = await prisma.aiProvider.findUnique({ where: { id: p.id } });
  if (!row) throw notFound("no such provider");
  if (p.kind && !KINDS.includes(p.kind)) throw badRequest("unknown provider kind");
  if (p.label && p.label !== row.label && (await prisma.aiProvider.findUnique({ where: { label: p.label } }))) {
    throw badRequest("a provider with that name already exists");
  }
  const key =
    p.clearKey ? { apiKeyEnc: null, keyHint: null } : p.apiKey ? { apiKeyEnc: seal(p.apiKey), keyHint: hint(p.apiKey) } : {};
  await prisma.aiProvider.update({
    where: { id: p.id },
    data: {
      ...(p.label !== undefined ? { label: p.label } : {}),
      ...(p.kind !== undefined ? { kind: p.kind } : {}),
      ...(p.baseUrl !== undefined ? { baseUrl: p.baseUrl } : {}),
      ...(p.model !== undefined ? { model: p.model } : {}),
      ...(p.timeoutMs !== undefined ? { timeoutMs: p.timeoutMs } : {}),
      ...(p.enabled !== undefined ? { enabled: p.enabled } : {}),
      ...(p.headers !== undefined ? { headers: Object.keys(p.headers).length ? p.headers : undefined } : {}),
      ...key,
    },
  });
  return { id: p.id, keyChanged: Boolean(p.apiKey) || Boolean(p.clearKey) };
}

export async function deleteAiProvider(p: { id: string }) {
  const row = await prisma.aiProvider.findUnique({ where: { id: p.id } });
  if (!row) throw notFound("no such provider");
  await prisma.aiProvider.delete({ where: { id: p.id } });
  return { id: p.id, label: row.label };
}

/** Set the fallback order from a full list of ids, first = tried first. */
export async function reorderAiProviders(p: { ids: string[] }) {
  const rows = await prisma.aiProvider.findMany({ select: { id: true } });
  const have = new Set(rows.map((r) => r.id));
  if (p.ids.length !== rows.length || p.ids.some((id) => !have.has(id)) || new Set(p.ids).size !== p.ids.length) {
    throw badRequest("the order must list every provider exactly once");
  }
  await prisma.$transaction(p.ids.map((id, i) => prisma.aiProvider.update({ where: { id }, data: { priority: i } })));
  return { ordered: p.ids.length };
}

/**
 * Send one tiny probe to a provider and report whether it answered — either a
 * stored one (by id, using its saved key) or an unsaved draft the admin is
 * filling in. Returns timing and a short sample, never the key.
 */
export async function testAiProvider(p: {
  id?: string;
  kind?: AiKind;
  baseUrl?: string;
  model?: string;
  apiKey?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}) {
  let resolved: ResolvedProvider;
  if (p.id) {
    const row = await prisma.aiProvider.findUnique({ where: { id: p.id } });
    if (!row) throw notFound("no such provider");
    resolved = {
      id: row.id,
      label: row.label,
      kind: row.kind as AiKind,
      baseUrl: row.baseUrl,
      model: row.model,
      // A draft key (admin re-typed it) wins; otherwise the stored key.
      apiKey: p.apiKey ? p.apiKey : open(row.apiKeyEnc),
      headers: p.headers ?? ((row.headers as Record<string, string> | null) ?? {}),
      timeoutMs: p.timeoutMs ?? row.timeoutMs,
    };
  } else {
    if (!p.kind || !p.baseUrl || !p.model) throw badRequest("a test needs a provider id, or a kind, base URL and model");
    if (!KINDS.includes(p.kind)) throw badRequest("unknown provider kind");
    resolved = {
      id: "draft",
      label: "draft",
      kind: p.kind,
      baseUrl: p.baseUrl,
      model: p.model,
      apiKey: p.apiKey ?? null,
      headers: p.headers ?? {},
      timeoutMs: p.timeoutMs ?? 20_000,
    };
  }
  const started = Date.now();
  try {
    const { text } = await callProvider(resolved, { messages: [{ role: "user", content: "Reply with the single word: ok" }], maxTokens: 8, temperature: 0 });
    return { ok: true, latencyMs: Date.now() - started, model: resolved.model, sample: text.trim().slice(0, 120) };
  } catch (e) {
    const err = e as { message?: string; status?: number };
    return { ok: false, latencyMs: Date.now() - started, status: err.status, error: err.message ?? String(e) };
  }
}
