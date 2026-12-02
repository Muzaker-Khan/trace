import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { RankBars, SeverityStrip, SeverityTrend } from "../components/Charts";
import { EventDrawer } from "../components/EventDrawer";
import { Badge, Empty, ErrorNote, Notice, PageHeader, Panel, Severity, Skeleton, Stat, StatusBadge, type Tone } from "../components/ui";
import { rpc } from "../lib/api";
import { ago, fullTime, label, num } from "../lib/format";
import { useNow } from "../lib/hooks";
import { useQuery } from "../lib/query";
import type { EventRow, IncidentPageData, Overview, Page, Trend } from "../lib/types";

const POSTURE_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "info", clean: "good", unknown: "neutral" };

export default function OverviewPage() {
  const navigate = useNavigate();
  useNow();
  const [hours, setHours] = useState(24);
  const [openEvent, setOpenEvent] = useState<string | null>(null);

  const overview = useQuery<Overview>("overview", (s) => rpc("getOverview", {}, s), { topics: ["events", "incidents", "response"], staleMs: 15_000 });
  const trend = useQuery<Trend>(`trend:${hours}`, (s) => rpc("getAlertTrend", { hours }, s), { topics: ["events"], staleMs: 30_000 });
  const incidents = useQuery<IncidentPageData>("overview:incidents", (s) => rpc("listIncidents", { limit: 6, statuses: ["open", "acknowledged"] }, s), { topics: ["incidents"] });
  const alerts = useQuery<Page<EventRow>>("overview:alerts", (s) => rpc("listEvents", { limit: 8, scope: "alerts" }, s), { topics: ["events"] });

  const o = overview.data;
  return (
    <>
      <PageHeader title="Overview" subtitle="What needs attention now, across scanning, runtime detection and enforcement." />

      {overview.error ? (
        <ErrorNote error={overview.error} onRetry={overview.refetch} />
      ) : !o ? (
        <div className="stats">
          <Skeleton rows={1} height={92} />
        </div>
      ) : (
        <>
          {(!o.gateway.reachable || !o.engine.reachable || o.scannerError) && (
            <Notice tone="warn">
              <strong>Part of TRACE isn't answering:</strong>{" "}
              {[!o.gateway.reachable && "the MCP gateway", !o.engine.reachable && "the correlation engine", o.scannerError && "the scanner"].filter(Boolean).join(", ")}. What is shown below is what was already recorded.{" "}
              <Link to="/settings">See system health</Link>
            </Notice>
          )}
          <div className="stats">
            <Stat
              icon="findings"
              label="Risk posture"
              tone={POSTURE_TONE[o.riskPosture]}
              value={label(o.riskPosture)}
              sub={o.findings ? `${num(o.findings.total)} static findings` : "scanner unreachable"}
            />
            <Link className="stat-link" to="/incidents?status=open,acknowledged">
              <Stat icon="incident" label="Open incidents" tone={o.incidents.open ? "bad" : "good"} value={num(o.incidents.open)} sub={<SeverityStrip bySeverity={o.incidents.openBySeverity} />} />
            </Link>
            <Link className="stat-link" to="/alerts?range=24h">
              <Stat icon="alert" label="Alerts, last 24 hours" value={num(o.alerts24h.total)} sub={<SeverityStrip bySeverity={o.alerts24h.bySeverity} />} />
            </Link>
            <Link className="stat-link" to="/findings?tab=fingerprints">
              <Stat icon="lock" label="Tools fingerprinted" tone={o.tools.drifted ? "warn" : undefined} value={num(o.tools.fingerprinted)} sub={o.tools.drifted ? `${num(o.tools.drifted)} changed after approval` : "none changed since first seen"} />
            </Link>
            <Link className="stat-link" to="/response">
              <Stat icon="response" label="Tools quarantined" tone={o.quarantined ? "warn" : undefined} value={o.quarantined == null ? "—" : num(o.quarantined)} sub={o.quarantined == null ? "gateway control unreachable" : "blocked at the gateway"} />
            </Link>
            <Link className="stat-link" to="/engine">
              <Stat icon="engine" label="Correlation engine" tone={o.engine.reachable ? "good" : "neutral"} value={o.engine.reachable ? `${o.engine.workersAlive} workers` : "Not running"} sub={o.engine.reachable ? `${num(o.engine.alertsPublished)} alerts correlated` : undefined} />
            </Link>
          </div>
        </>
      )}

      <div className="grid-2-1">
        <Panel
          title="Alerts over time"
          actions={
            <div className="seg" role="group" aria-label="Period">
              {[
                [24, "24 hours"],
                [168, "7 days"],
                [720, "30 days"],
              ].map(([h, text]) => (
                <button key={h} type="button" className={hours === h ? "on" : ""} aria-pressed={hours === h} onClick={() => setHours(h as number)}>
                  {text}
                </button>
              ))}
            </div>
          }
        >
          {trend.error ? <ErrorNote error={trend.error} onRetry={trend.refetch} /> : !trend.data ? <Skeleton rows={1} height={220} /> : <SeverityTrend buckets={trend.data.buckets} unit={trend.data.unit} />}
        </Panel>

        <Panel title="Tools in the most alerts" hint="Last 7 days">
          {!o ? <Skeleton rows={5} height={22} /> : <RankBars items={o.topTools} onPick={(name) => navigate(`/alerts?q=${encodeURIComponent(name)}&range=7d`)} />}
        </Panel>
      </div>

      <div className="grid-2">
        <Panel title="Incidents to work" actions={<Link to="/incidents">All incidents</Link>} flush>
          {incidents.error ? (
            <ErrorNote error={incidents.error} onRetry={incidents.refetch} />
          ) : !incidents.data ? (
            <Skeleton rows={5} />
          ) : incidents.data.items.length === 0 ? (
            <Empty title="No open incidents" icon="check">
              Nothing is waiting for triage.
            </Empty>
          ) : (
            <ul className="feed">
              {incidents.data.items.map((i) => (
                <li key={i.id}>
                  <Link to={`/incidents/${i.id}`} className="feed-row">
                    <Severity level={i.severity} compact />
                    <span className="feed-main">
                      <span className="feed-title">{i.title}</span>
                      <span className="hint">
                        {i.alertCount} {i.alertCount === 1 ? "alert" : "alerts"} · {i.assignedTo ?? "unassigned"}
                      </span>
                    </span>
                    <StatusBadge status={i.status} />
                    <time className="hint" title={fullTime(i.lastSeenAt)}>
                      {ago(i.lastSeenAt)}
                    </time>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Latest alerts" actions={<Link to="/alerts">All alerts</Link>} flush>
          {alerts.error ? (
            <ErrorNote error={alerts.error} onRetry={alerts.refetch} />
          ) : !alerts.data ? (
            <Skeleton rows={5} />
          ) : alerts.data.items.length === 0 ? (
            <Empty title="No alerts yet">Run a scenario from Investigate to see the detectors work.</Empty>
          ) : (
            <ul className="feed">
              {alerts.data.items.map((a) => (
                <li key={a.id}>
                  <button type="button" className="feed-row" onClick={() => setOpenEvent(a.id)}>
                    <Severity level={a.severity} compact />
                    <span className="feed-main">
                      <span className="feed-title">{a.activityName}</span>
                      <span className="hint">{a.summary || a.toolName || "—"}</span>
                    </span>
                    {a.toolName && <Badge>{a.toolName}</Badge>}
                    <time className="hint" title={fullTime(a.occurredAt)}>
                      {ago(a.occurredAt)}
                    </time>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {o && o.topKinds.length > 0 && (
        <Panel title="What kind of alerts" hint="Last 7 days">
          <RankBars items={o.topKinds} onPick={(name) => navigate(`/alerts?kind=${encodeURIComponent(name)}&range=7d`)} />
        </Panel>
      )}

      <EventDrawer id={openEvent} onClose={() => setOpenEvent(null)} onOpen={setOpenEvent} />
    </>
  );
}
