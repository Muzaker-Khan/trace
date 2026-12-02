import { useMemo } from "react";

import { DataTable, type Column } from "../components/DataTable";
import { EventDrawer } from "../components/EventDrawer";
import { ChipFilter, FilterBar, SearchBox } from "../components/FilterBar";
import { Empty, PageHeader, Severity, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { ago, fullTime } from "../lib/format";
import { useNow, useUrlState } from "../lib/hooks";
import { useInfinite } from "../lib/query";
import { SEVERITIES, type EventRow, type Page } from "../lib/types";

type Scope = "alerts" | "response" | "telemetry";

const SCOPES: Array<{ id: Scope; label: string; noun: string; empty: string }> = [
  { id: "alerts", label: "Alerts", noun: "alert", empty: "No alerts match. Run a scenario from Investigate to see the detectors work." },
  { id: "response", label: "Responses", noun: "response", empty: "Nothing has been quarantined, blocked or released yet." },
  { id: "telemetry", label: "Tool calls", noun: "tool call", empty: "No tool calls recorded yet." },
];

const KINDS: Record<Scope, string[]> = {
  alerts: ["Runtime Chain Alert", "IADS Score", "Correlated Exploitation", "Tool Contract Drift", "Response Injection", "Baseline Deviation"],
  response: ["Autonomous Response", "Operator Response"],
  telemetry: [],
};

const RANGES: Array<[string, string, number]> = [
  ["", "Any time", 0],
  ["1h", "Last hour", 3_600_000],
  ["24h", "Last 24 hours", 86_400_000],
  ["7d", "Last 7 days", 7 * 86_400_000],
];

export default function AlertsPage() {
  const url = useUrlState();
  useNow();
  const scope = (SCOPES.find((s) => s.id === url.get("tab")) ?? SCOPES[0]).id;
  const meta = SCOPES.find((s) => s.id === scope)!;
  const q = url.get("q");
  const severities = url.list("sev");
  const kind = url.get("kind");
  const range = url.get("range");
  const openId = url.get("event") || null;

  // The range is a moving window; the minute it was chosen in is close enough
  // and keeps the query key stable while scrolling.
  const since = useMemo(() => {
    const ms = RANGES.find(([id]) => id === range)?.[2] ?? 0;
    return ms ? new Date(Math.floor((Date.now() - ms) / 60_000) * 60_000).toISOString() : undefined;
  }, [range]);

  const key = `events:${scope}:${q}:${severities.join()}:${kind}:${since ?? ""}`;
  const list = useInfinite<EventRow>(
    key,
    (cursor, signal) =>
      rpc<Page<EventRow>>(
        "listEvents",
        { scope, limit: 50, ...(cursor ? { cursor } : {}), ...(q ? { q } : {}), ...(severities.length ? { severities } : {}), ...(kind ? { kinds: [kind] } : {}), ...(since ? { since } : {}) },
        signal
      ),
    { topics: ["events"] }
  );

  const columns: Array<Column<EventRow>> = [
    { key: "sev", header: "Severity", width: "112px", render: (r) => <Severity level={r.severity} /> },
    { key: "type", header: "Type", width: "minmax(150px, 1.1fr)", render: (r) => r.activityName },
    { key: "summary", header: "Summary", width: "minmax(200px, 2.6fr)", render: (r) => <span className="muted">{r.summary || "—"}</span> },
    { key: "tool", header: "Tool", width: "minmax(110px, 1fr)", render: (r) => (r.toolName ? <code>{r.toolName}</code> : "—") },
    { key: "server", header: "Server", width: "minmax(110px, 1fr)", render: (r) => r.mcpServer ?? "—" },
    { key: "when", header: "When", width: "128px", align: "right", render: (r) => <time dateTime={r.occurredAt} title={fullTime(r.occurredAt)}>{ago(r.occurredAt)}</time> },
  ];

  const filtered = Boolean(q || severities.length || kind || range);

  return (
    <>
      <PageHeader title="Alerts" subtitle="What the detectors raised, what was done about it, and the tool calls underneath." />
      <Tabs<Scope>
        label="Event type"
        active={scope}
        onChange={(id) => url.set({ tab: id === "alerts" ? null : id, kind: null, event: null })}
        tabs={SCOPES.map((s) => ({ id: s.id, label: s.label, count: s.id === scope ? list.total : undefined }))}
      />
      <TabPanel id={scope}>
        <FilterBar active={filtered} onClear={() => url.set({ q: null, sev: null, kind: null, range: null })}>
          <SearchBox value={q} onChange={(v) => url.set({ q: v || null })} placeholder="Search tool, server or type" />
          {scope !== "telemetry" && <ChipFilter label="Severity" options={SEVERITIES} selected={severities} onChange={(v) => url.set({ sev: v })} render={(s) => <Severity level={s} />} />}
          {KINDS[scope].length > 0 && (
            <select aria-label="Type" value={kind} onChange={(e) => url.set({ kind: e.target.value || null })}>
              <option value="">All types</option>
              {KINDS[scope].map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
          )}
          <select aria-label="Time range" value={range} onChange={(e) => url.set({ range: e.target.value || null })}>
            {RANGES.map(([id, text]) => (
              <option key={id} value={id}>
                {text}
              </option>
            ))}
          </select>
        </FilterBar>

        <DataTable
          label={meta.label}
          noun={meta.noun}
          columns={columns}
          rows={list.items}
          rowKey={(r) => r.id}
          onOpen={(r) => url.set({ event: r.id })}
          selectedKey={openId}
          loading={list.loading}
          error={list.error}
          onRetry={list.refresh}
          total={list.total}
          hasMore={list.hasMore}
          loadingMore={list.loadingMore}
          onLoadMore={list.loadMore}
          pendingCount={list.pendingCount}
          onShowPending={list.showPending}
          empty={<Empty title={filtered ? "Nothing matches these filters" : `No ${meta.noun}s yet`}>{filtered ? "Try a wider time range or fewer filters." : meta.empty}</Empty>}
        />
      </TabPanel>

      <EventDrawer id={openId} onClose={() => url.set({ event: null })} onOpen={(id) => url.set({ event: id })} />
    </>
  );
}
