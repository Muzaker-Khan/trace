import { useState, type FormEvent } from "react";

import { DataTable, type Column } from "../components/DataTable";
import { Drawer, useConfirm, useToast } from "../components/overlays";
import { RequirePermission } from "../components/Shell";
import { Badge, Button, Field, Notice } from "../components/ui";
import { rpc } from "../lib/api";
import { invalidate, useQuery } from "../lib/query";
import type { AiKind, AiProviderRow, AiStatus, AiTestResult } from "../lib/types";

// Presets prefill the wire format, base URL and a sensible default model. The
// base URLs are the public/local defaults as of late 2026; the model is only a
// suggestion the administrator can change. "needsKey: false" marks the local
// servers that take no API key.
interface Preset {
  id: string;
  name: string;
  kind: AiKind;
  baseUrl: string;
  model: string;
  needsKey: boolean;
  note?: string;
}
const PRESETS: Preset[] = [
  { id: "custom", name: "Custom (OpenAI-compatible)", kind: "openai", baseUrl: "", model: "", needsKey: false },
  { id: "ollama", name: "Ollama (local)", kind: "ollama", baseUrl: "http://localhost:11434", model: "llama3.2:3b", needsKey: false, note: "From inside a container use http://host.docker.internal:11434" },
  { id: "lmstudio", name: "LM Studio (local)", kind: "openai", baseUrl: "http://localhost:1234/v1", model: "local-model", needsKey: false },
  { id: "llamacpp", name: "llama.cpp (local)", kind: "openai", baseUrl: "http://localhost:8080/v1", model: "local-model", needsKey: false },
  { id: "vllm", name: "vLLM (local)", kind: "openai", baseUrl: "http://localhost:8000/v1", model: "", needsKey: false },
  { id: "openai", name: "OpenAI", kind: "openai", baseUrl: "https://api.openai.com/v1", model: "gpt-4o-mini", needsKey: true },
  { id: "groq", name: "Groq (free tier)", kind: "openai", baseUrl: "https://api.groq.com/openai/v1", model: "llama-3.3-70b-versatile", needsKey: true },
  { id: "openrouter", name: "OpenRouter (has free models)", kind: "openai", baseUrl: "https://openrouter.ai/api/v1", model: "", needsKey: true },
  { id: "gemini", name: "Google Gemini", kind: "openai", baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai", model: "gemini-2.0-flash", needsKey: true },
  { id: "mistral", name: "Mistral", kind: "openai", baseUrl: "https://api.mistral.ai/v1", model: "mistral-small-latest", needsKey: true },
  { id: "deepseek", name: "DeepSeek", kind: "openai", baseUrl: "https://api.deepseek.com/v1", model: "deepseek-chat", needsKey: true },
  { id: "together", name: "Together AI", kind: "openai", baseUrl: "https://api.together.xyz/v1", model: "", needsKey: true },
  { id: "cerebras", name: "Cerebras (free tier)", kind: "openai", baseUrl: "https://api.cerebras.ai/v1", model: "llama3.1-8b", needsKey: true },
  { id: "anthropic", name: "Anthropic Claude", kind: "anthropic", baseUrl: "https://api.anthropic.com/v1", model: "claude-3-5-haiku-20241022", needsKey: true },
];

const KIND_LABEL: Record<AiKind, string> = { openai: "OpenAI-compatible", ollama: "Ollama", anthropic: "Anthropic" };

const refresh = () => invalidate((k) => k.startsWith("ai:"));

export function AiProviders() {
  return (
    <RequirePermission module="admin" action="admin">
      <Providers />
    </RequirePermission>
  );
}

function Providers() {
  const toast = useToast();
  const confirm = useConfirm();
  const list = useQuery<{ providers: AiProviderRow[] }>("ai:providers", (s) => rpc("listAiProviders", {}, s), { staleMs: 8000, refetchMs: 15_000 });
  const status = useQuery<AiStatus>("ai:status", (s) => rpc("getAiStatus", {}, s), { staleMs: 8000 });
  const [editing, setEditing] = useState<AiProviderRow | null>(null);
  const [adding, setAdding] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);

  const rows = list.data?.providers ?? [];

  async function run(done: string, fn: () => Promise<unknown>) {
    try {
      await fn();
      toast.ok(done);
      refresh();
    } catch (e) {
      toast.error(e);
    }
  }

  async function move(i: number, dir: -1 | 1) {
    const next = [...rows];
    const j = i + dir;
    if (j < 0 || j >= next.length) return;
    [next[i], next[j]] = [next[j], next[i]];
    await run("Fallback order updated.", () => rpc("reorderAiProviders", { ids: next.map((p) => p.id) }));
  }

  async function toggle(p: AiProviderRow) {
    await run(p.enabled ? `${p.label} is paused.` : `${p.label} is active.`, () => rpc("updateAiProvider", { id: p.id, enabled: !p.enabled }));
  }

  async function test(p: AiProviderRow) {
    setTestingId(p.id);
    try {
      const r = await rpc<AiTestResult>("testAiProvider", { id: p.id });
      if (r.ok) toast.ok(`${p.label} answered in ${r.latencyMs} ms${r.sample ? ` — “${r.sample}”` : ""}.`);
      else toast.error(`${p.label} didn't answer${r.status ? ` (${r.status})` : ""}: ${r.error ?? "unknown error"}`);
    } catch (e) {
      toast.error(e);
    } finally {
      setTestingId(null);
    }
  }

  async function remove(p: AiProviderRow) {
    if (!(await confirm({ title: `Remove ${p.label}?`, body: <p>It drops out of the fallback chain and its stored key is deleted. This can't be undone.</p>, confirmLabel: "Remove provider", danger: true }))) return;
    await run(`${p.label} removed.`, () => rpc("deleteAiProvider", { id: p.id }));
  }

  const columns: Array<Column<AiProviderRow>> = [
    {
      key: "order",
      header: "#",
      width: "78px",
      render: (p) => {
        const i = rows.findIndex((r) => r.id === p.id);
        return (
          <span className="row">
            <Button small variant="ghost" icon="arrowUp" aria-label="Move up" disabled={i === 0} onClick={() => void move(i, -1)} />
            <Button small variant="ghost" icon="chevronDown" aria-label="Move down" disabled={i === rows.length - 1} onClick={() => void move(i, 1)} />
          </span>
        );
      },
    },
    { key: "label", header: "Provider", width: "minmax(160px, 1.6fr)", render: (p) => <span className="who"><strong>{p.label}</strong><span className="hint">{KIND_LABEL[p.kind]}</span></span> },
    { key: "model", header: "Model", width: "minmax(140px, 1.4fr)", render: (p) => <code>{p.model}</code> },
    { key: "key", header: "Key", width: "130px", render: (p) => (p.hasKey ? <Badge tone="good">set {p.keyHint}</Badge> : <Badge tone="neutral">none</Badge>) },
    {
      key: "state",
      header: "State",
      width: "150px",
      render: (p) => (
        <span className="tags">
          {p.enabled ? <Badge tone="good">active</Badge> : <Badge tone="neutral">paused</Badge>}
          {p.inCooldown && <Badge tone="warn">cooling down</Badge>}
        </span>
      ),
    },
    {
      key: "act",
      header: "",
      width: "290px",
      align: "right",
      render: (p) => (
        <span className="row end">
          <Button small busy={testingId === p.id} onClick={() => void test(p)}>Test</Button>
          <Button small onClick={() => void toggle(p)}>{p.enabled ? "Pause" : "Resume"}</Button>
          <Button small onClick={() => setEditing(p)}>Edit</Button>
          <Button small variant="danger" onClick={() => void remove(p)}>Remove</Button>
        </span>
      ),
    },
  ];

  return (
    <div className="stack">
      <Notice tone="info">
        TRACE tries these providers <strong>in order, top first</strong>. If one is rate-limited, erroring or unreachable it is skipped — put on a short cooldown — and the next is used. Add a local model (Ollama, LM Studio) and a cloud key or two, and a model stays reachable when any one of them is down.
      </Notice>
      {status.data?.keySource === "file" && (
        <Notice tone="warn">
          Keys are encrypted at rest with a key generated on this host. For a real deployment, set <code>TRACE_SECRET_KEY</code> (32 bytes) from your secret store so the encryption key isn't kept beside the database.
        </Notice>
      )}

      <div className="row end above-table">
        <Button variant="primary" icon="plus" onClick={() => setAdding(true)}>Add provider</Button>
      </div>
      <DataTable label="AI providers" columns={columns} rows={rows} rowKey={(p) => p.id} loading={list.loading} error={list.error} onRetry={list.refetch} empty={<EmptyProviders onAdd={() => setAdding(true)} />} />

      <Drawer open={adding} onClose={() => setAdding(false)} title="Add AI provider">
        <ProviderForm onDone={() => (setAdding(false), refresh())} />
      </Drawer>
      <Drawer open={Boolean(editing)} onClose={() => setEditing(null)} title="Edit provider" subtitle={editing?.label}>
        {editing && <ProviderForm existing={editing} onDone={() => (setEditing(null), refresh())} />}
      </Drawer>
    </div>
  );
}

function EmptyProviders({ onAdd }: { onAdd: () => void }) {
  return (
    <div className="empty">
      <strong>No AI providers yet</strong>
      <p>Add a local model or an API key to give TRACE a language model with automatic fallback.</p>
      <Button icon="plus" onClick={onAdd}>Add provider</Button>
    </div>
  );
}

function ProviderForm({ existing, onDone }: { existing?: AiProviderRow; onDone: () => void }) {
  const toast = useToast();
  const [presetId, setPresetId] = useState("custom");
  const [label, setLabel] = useState(existing?.label ?? "");
  const [kind, setKind] = useState<AiKind>(existing?.kind ?? "openai");
  const [baseUrl, setBaseUrl] = useState(existing?.baseUrl ?? "");
  const [model, setModel] = useState(existing?.model ?? "");
  const [apiKey, setApiKey] = useState("");
  const [clearKey, setClearKey] = useState(false);
  const [timeoutS, setTimeoutS] = useState(existing ? Math.round(existing.timeoutMs / 1000) : 30);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function applyPreset(id: string) {
    setPresetId(id);
    const p = PRESETS.find((x) => x.id === id);
    if (!p || p.id === "custom") return;
    setKind(p.kind);
    setBaseUrl(p.baseUrl);
    setModel(p.model);
    if (!label) setLabel(p.name.replace(/\s*\(.*\)$/, ""));
  }

  async function test() {
    setTesting(true);
    setError(null);
    try {
      const r = await rpc<AiTestResult>("testAiProvider", {
        ...(existing && !apiKey && !clearKey ? { id: existing.id } : { kind, baseUrl: baseUrl.trim(), model: model.trim(), ...(apiKey ? { apiKey } : {}) }),
        timeoutMs: timeoutS * 1000,
      });
      if (r.ok) toast.ok(`Answered in ${r.latencyMs} ms${r.sample ? ` — “${r.sample}”` : ""}.`);
      else setError(`Didn't answer${r.status ? ` (HTTP ${r.status})` : ""}: ${r.error ?? "unknown error"}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setTesting(false);
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (existing) {
        await rpc("updateAiProvider", {
          id: existing.id,
          label: label.trim(),
          kind,
          baseUrl: baseUrl.trim(),
          model: model.trim(),
          timeoutMs: timeoutS * 1000,
          ...(clearKey ? { clearKey: true } : apiKey ? { apiKey } : {}),
        });
        toast.ok(`${label.trim()} saved.`);
      } else {
        await rpc("createAiProvider", { label: label.trim(), kind, baseUrl: baseUrl.trim(), model: model.trim(), timeoutMs: timeoutS * 1000, ...(apiKey ? { apiKey } : {}) });
        toast.ok(`${label.trim()} added to the fallback chain.`);
      }
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const preset = PRESETS.find((x) => x.id === presetId);
  const valid = label.trim().length > 0 && /^https?:\/\/\S+$/.test(baseUrl.trim()) && model.trim().length > 0;

  return (
    <form className="form" onSubmit={onSubmit}>
      {!existing && (
        <Field label="Start from a preset" hint={preset?.note}>
          {(id) => (
            <select id={id} value={presetId} onChange={(e) => applyPreset(e.target.value)}>
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          )}
        </Field>
      )}
      <Field label="Name" hint="How this provider shows in the chain, e.g. “Local Ollama” or “Groq free”.">
        {(id) => <input id={id} value={label} maxLength={60} onChange={(e) => setLabel(e.target.value)} required autoFocus={!existing} />}
      </Field>
      <Field label="Wire format">
        {(id) => (
          <select id={id} value={kind} onChange={(e) => setKind(e.target.value as AiKind)}>
            <option value="openai">OpenAI-compatible (/chat/completions)</option>
            <option value="ollama">Ollama native (/api/chat)</option>
            <option value="anthropic">Anthropic Messages (/messages)</option>
          </select>
        )}
      </Field>
      <Field label="Base URL" hint={kind === "ollama" ? "Ollama's root, e.g. http://localhost:11434 (the router adds /api/chat)." : "Up to the version segment, e.g. https://api.groq.com/openai/v1 (the router adds /chat/completions)."}>
        {(id) => <input id={id} value={baseUrl} maxLength={300} placeholder="https://…" onChange={(e) => setBaseUrl(e.target.value)} required />}
      </Field>
      <Field label="Model">
        {(id) => <input id={id} value={model} maxLength={120} placeholder={kind === "ollama" ? "llama3.2:3b" : "gpt-4o-mini"} onChange={(e) => setModel(e.target.value)} required />}
      </Field>
      <Field
        label={existing?.hasKey ? "Replace API key" : "API key"}
        hint={existing?.hasKey ? `A key is stored (${existing.keyHint}). Leave blank to keep it; local servers need none.` : "Stored encrypted and never shown again. Local servers (Ollama, LM Studio) need none."}
      >
        {(id) => <input id={id} type="password" autoComplete="off" value={apiKey} maxLength={400} placeholder={existing?.hasKey ? "•••• (unchanged)" : ""} disabled={clearKey} onChange={(e) => setApiKey(e.target.value)} />}
      </Field>
      {existing?.hasKey && (
        <label className="check">
          <input type="checkbox" checked={clearKey} onChange={(e) => (setClearKey(e.target.checked), e.target.checked && setApiKey(""))} /> Remove the stored key (use no key)
        </label>
      )}
      <Field label="Timeout (seconds)" hint="How long to wait before giving up on this provider and trying the next.">
        {(id) => <input id={id} type="number" min={1} max={120} value={timeoutS} onChange={(e) => setTimeoutS(Math.max(1, Math.min(120, Number(e.target.value) || 30)))} />}
      </Field>

      {error && <Notice tone="bad">{error}</Notice>}
      <div className="row end">
        <Button type="button" busy={testing} disabled={!valid} onClick={() => void test()}>Test</Button>
        <Button variant="primary" type="submit" busy={busy} disabled={!valid}>{existing ? "Save" : "Add provider"}</Button>
      </div>
    </form>
  );
}
