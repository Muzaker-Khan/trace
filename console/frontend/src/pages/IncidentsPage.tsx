import { useNavigate } from "react-router-dom";

import { DataTable, type Column } from "../components/DataTable";
import { ChipFilter, FilterBar, SearchBox } from "../components/FilterBar";
import { Badge, Empty, Notice, PageHeader, Severity, StatusBadge, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { ago, fullTime } from "../lib/format";
import { useNow, useUrlState } from "../lib/hooks";
import { useInfinite } from "../lib/query";
import { SEVERITIES, type IncidentPageData, type IncidentRow } from "../lib/types";

// Queues an analyst actually works from, not one tab per status value.
const QUEUES = [
  { id: "active", label: "Needs work", statuses: ["open", "acknowledged"] },
  { id: "contained", label: "Contained", statuses: ["contained"] },
  { id: "closed", label: "Closed", statuses: ["resolved", "false_positive"] },
  { id: "all", label: "All", statuses: [] as string[] },
] as const;
type Queue = (typeof QUEUES)[number]["id"];

export default function IncidentsPage() {
  const url = useUrlState();
  const navigate = useNavigate();
  useNow();
  // "?status=open,acknowledged" (links from the overview) picks the queue too.
  const fromStatus = url.get("status") ? QUEUES.find((x) => x.statuses.join() === url.get("status"))?.id : undefined;
  const queue: Queue = (QUEUES.find((x) => x.id === url.get("queue"))?.id ?? fromStatus ?? "active") as Queue;
  const statuses = QUEUES.find((x) => x.id === queue)!.statuses;
  const q = url.get("q");
  const severities = url.list("sev");

  const list = useInfinite<IncidentRow, { byStatus: Record<string, number> | null; syncError: string | null }>(
    `incidents:${queue}:${q}:${severities.join()}`,
    (cursor, signal) =>
      rpc<IncidentPageData>("listIncidents", { limit: 50, ...(cursor ? { cursor } : {}), ...(statuses.length ? { statuses: [...statuses] } : {}), ...(q ? { q } : {}), ...(severities.length ? { severities } : {}) }, signal),
    { topics: ["incidents"] }
  );

  const by = list.extra?.byStatus ?? null;
  const count = (ids: readonly string[]) => (by ? (ids.length ? ids.reduce((n, s) => n + (by[s] ?? 0), 0) : Object.values(by).reduce((a, b) => a + b, 0)) : null);

  const columns: Array<Column<IncidentRow>> = [
    { key: "sev", header: "Severity", width: "112px", render: (r) => <Severity level={r.severity} /> },
    { key: "title", header: "Incident", width: "minmax(240px, 3fr)", render: (r) => <span className="strong">{r.title}</span> },
    { key: "status", header: "Status", width: "132px", render: (r) => <StatusBadge status={r.status} /> },
    { key: "owner", header: "Assigned to", width: "minmax(120px, 1.2fr)", render: (r) => r.assignedTo ?? <span className="muted">Unassigned</span> },
    { key: "atlas", header: "ATLAS", width: "minmax(110px, 1fr)", render: (r) => (r.mitreTechniques.length ? <span className="tags">{r.mitreTechniques.slice(0, 2).map((t) => <Badge key={t}>{t}</Badge>)}{r.mitreTechniques.length > 2 && <span className="muted">+{r.mitreTechniques.length - 2}</span>}</span> : "—") },
    { key: "alerts", header: "Alerts", width: "72px", align: "right", render: (r) => r.alertCount },
    { key: "seen", header: "Last activity", width: "128px", align: "right", render: (r) => <time dateTime={r.lastSeenAt} title={fullTime(r.lastSeenAt)}>{ago(r.lastSeenAt)}</time> },
  ];

  const filtered = Boolean(q || severities.length);
  return (
    <>
      <PageHeader title="Incidents" subtitle="Related alerts grouped into one case each, with an owner and a status. New evidence reopens a closed incident." />
      {list.extra?.syncError && (
        <Notice tone="warn">The correlation engine isn't answering, so no new incidents are arriving. Stored incidents are shown. ({list.extra.syncError})</Notice>
      )}
      <Tabs<Queue>
        label="Incident queue"
        active={queue}
        onChange={(id) => url.set({ queue: id === "active" ? null : id, status: null })}
        tabs={QUEUES.map((x) => ({ id: x.id, label: x.label, count: count(x.statuses) }))}
      />
      <TabPanel id={queue}>
        <FilterBar active={filtered} onClear={() => url.set({ q: null, sev: null })}>
          <SearchBox value={q} onChange={(v) => url.set({ q: v || null })} placeholder="Search title, server or owner" />
          <ChipFilter label="Severity" options={SEVERITIES} selected={severities} onChange={(v) => url.set({ sev: v })} render={(s) => <Severity level={s} />} />
        </FilterBar>
        <DataTable
          label="Incidents"
          noun="incident"
          columns={columns}
          rows={list.items}
          rowKey={(r) => r.id}
          onOpen={(r) => navigate(`/incidents/${r.id}`)}
          loading={list.loading}
          error={list.error}
          onRetry={list.refresh}
          total={list.total}
          hasMore={list.hasMore}
          loadingMore={list.loadingMore}
          onLoadMore={list.loadMore}
          pendingCount={list.pendingCount}
          onShowPending={list.showPending}
          empty={
            <Empty title={filtered ? "Nothing matches these filters" : queue === "active" ? "Nothing needs work" : "No incidents here"} icon={queue === "active" && !filtered ? "check" : "info"}>
              {filtered ? "Clear the filters to see the whole queue." : "Incidents appear when the correlation engine links alerts from real traffic."}
            </Empty>
          }
        />
      </TabPanel>
    </>
  );
}
