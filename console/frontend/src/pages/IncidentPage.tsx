import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { Icon } from "../components/Icon";
import { JsonView } from "../components/JsonView";
import { useToast } from "../components/overlays";
import { Badge, Button, Empty, ErrorNote, Facts, Notice, Panel, Severity, Skeleton, StatusBadge, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fullTime, label } from "../lib/format";
import { invalidate, useQuery } from "../lib/query";
import { INCIDENT_STATUSES, type IncidentAlert, type IncidentDetail } from "../lib/types";

type Tab = "timeline" | "activity" | "details";

export default function IncidentPage() {
  const { id = "" } = useParams();
  const { can, user } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useState<Tab>("timeline");
  const [busy, setBusy] = useState(false);
  const q = useQuery<IncidentDetail>(`incident:${id}`, (s) => rpc("getIncident", { id }, s), { topics: ["incidents"] });
  const canTriage = can("trace", "escalate");

  async function change(patch: { status?: string; assignedTo?: string }) {
    setBusy(true);
    try {
      await rpc("updateIncident", { id, ...patch });
      invalidate((k) => k === `incident:${id}` || k.startsWith("list:incidents") || k.startsWith("overview"));
      toast.ok(patch.status ? `Marked ${label(patch.status).toLowerCase()}.` : patch.assignedTo ? `Assigned to ${patch.assignedTo}.` : "Assignment cleared.");
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  if (q.error) {
    return (
      <>
        <Crumb />
        <ErrorNote error={q.error} onRetry={q.refetch} title="This incident didn't load" />
      </>
    );
  }
  if (!q.data) {
    return (
      <>
        <Crumb />
        <Skeleton rows={1} height={64} />
        <Skeleton rows={6} />
      </>
    );
  }

  const i = q.data.incident;
  const changes = i.notes.filter((n) => n.body.startsWith("[change] "));
  return (
    <>
      <Crumb />
      <header className="case-head">
        <div className="case-title">
          <Severity level={i.severity} />
          <h1>{i.title}</h1>
        </div>
        <div className="case-meta">
          <StatusBadge status={i.status} />
          <span className="hint">
            <Icon name="user" size={13} /> {i.assignedTo ?? "Unassigned"}
          </span>
          <span className="hint" title={fullTime(i.firstSeenAt)}>
            <Icon name="clock" size={13} /> first seen {ago(i.firstSeenAt)}, last activity {ago(i.lastSeenAt)}
          </span>
          <span className="hint">risk {i.riskScore}</span>
        </div>

        {canTriage && (
          <div className="case-actions">
            <label className="inline-field">
              Status
              <select value={i.status} disabled={busy} onChange={(e) => void change({ status: e.target.value })}>
                {INCIDENT_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {label(s)}
                  </option>
                ))}
              </select>
            </label>
            {i.assignedTo !== user?.email ? (
              <Button icon="user" busy={busy} onClick={() => void change({ assignedTo: user!.email })}>
                Assign to me
              </Button>
            ) : (
              <Button busy={busy} onClick={() => void change({ assignedTo: "" })}>
                Unassign
              </Button>
            )}
            {i.status === "open" && (
              <Button variant="primary" icon="check" busy={busy} onClick={() => void change({ status: "acknowledged", ...(i.assignedTo ? {} : { assignedTo: user!.email }) })}>
                Acknowledge
              </Button>
            )}
          </div>
        )}
      </header>

      {i.summary && <p className="lead">{i.summary}</p>}

      <Tabs<Tab>
        label="Incident"
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "timeline", label: "Timeline", count: q.data.alertsTotal },
          { id: "activity", label: "Notes and activity", count: i.notes.length },
          { id: "details", label: "Details" },
        ]}
      />
      <TabPanel id={tab}>
        {tab === "timeline" && (
          <>
            {q.data.alertsShown === 0 && q.data.alertsTotal > 0 ? (
              <Notice tone="info">
                This incident's {q.data.alertsTotal} alerts were recorded before TRACE began keeping alert details with incidents, so only their IDs remain. They are listed under Details.
              </Notice>
            ) : (
              q.data.alertsTotal > q.data.alertsShown && (
                <Notice tone="info">
                  Showing the first {q.data.alertsShown} of {q.data.alertsTotal} alerts. The IDs of the rest are under Details.
                </Notice>
              )
            )}
            {i.alerts.length === 0 ? (
              q.data.alertsTotal === 0 && <Empty title="No alerts recorded for this incident" />
            ) : (
              <ol className="timeline timeline-lg">
                {i.alerts.map((a) => (
                  <AlertStep key={a.id} alert={a} />
                ))}
              </ol>
            )}
          </>
        )}

        {tab === "activity" && (
          <div className="stack">
            {canTriage && <NoteForm incidentId={id} />}
            {i.notes.length === 0 ? (
              <Empty title="No notes yet">Write down what you checked and what you concluded, so the next person doesn't repeat it.</Empty>
            ) : (
              <ol className="notes">
                {[...i.notes].reverse().map((n) => {
                  const isChange = n.body.startsWith("[change] ");
                  return (
                    <li key={n.id} className={isChange ? "note change" : "note"}>
                      <div className="note-head">
                        <strong>{n.authorEmail}</strong>
                        <time className="hint" title={fullTime(n.createdAt)}>
                          {ago(n.createdAt)}
                        </time>
                      </div>
                      <p>{isChange ? n.body.slice(9) : n.body}</p>
                    </li>
                  );
                })}
              </ol>
            )}
          </div>
        )}

        {tab === "details" && (
          <div className="stack">
            <Panel title="About this incident">
              <Facts
                items={[
                  { label: "MCP server", value: i.mcpServer },
                  { label: "Source", value: i.source },
                  { label: "Grouping key", value: i.sourceKey ? <code>{i.sourceKey}</code> : null },
                  { label: "First seen", value: fullTime(i.firstSeenAt) },
                  { label: "Last activity", value: fullTime(i.lastSeenAt) },
                  { label: "Resolved", value: i.resolvedAt ? fullTime(i.resolvedAt) : null },
                  { label: "Status changes", value: String(changes.length) },
                  { label: "Incident ID", value: <code>{i.id}</code> },
                ]}
              />
            </Panel>
            <Panel title="MITRE ATLAS techniques">
              {i.mitreTechniques.length === 0 ? (
                <p className="hint">None mapped.</p>
              ) : (
                <div className="tags">
                  {i.mitreTechniques.map((t) => (
                    <a key={t} className="badge badge-info" href={`https://atlas.mitre.org/techniques/${encodeURIComponent(t)}`} target="_blank" rel="noreferrer noopener">
                      {t} <Icon name="external" size={11} />
                    </a>
                  ))}
                </div>
              )}
            </Panel>
            <JsonView title={`Alert IDs (${i.eventIds.length})`} value={i.eventIds} />
          </div>
        )}
      </TabPanel>
    </>
  );
}

function Crumb() {
  return (
    <nav className="crumb" aria-label="Breadcrumb">
      <Link to="/incidents">
        <Icon name="chevronLeft" size={14} /> Incidents
      </Link>
    </nav>
  );
}

function AlertStep({ alert }: { alert: IncidentAlert }) {
  const [open, setOpen] = useState(false);
  const d = alert.detail;
  const evidence = Array.isArray(d.evidence) ? (d.evidence as unknown[]).length : 0;
  return (
    <li>
      <span className={`timeline-dot sev-${alert.severity}`} aria-hidden="true" />
      <div className="timeline-main">
        <div className="timeline-top">
          <button type="button" className="timeline-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
            <Icon name={open ? "chevronDown" : "chevronRight"} size={14} />
            <strong>{label(alert.rule)}</strong>
          </button>
          <Severity level={alert.severity} />
          <span className="hint" title={fullTime(alert.occurredAt)}>
            {fullTime(alert.occurredAt)}
          </span>
        </div>
        <div className="timeline-sub">
          <code>{alert.key}</code>
          {alert.foundBy && <Badge>{alert.foundBy === "correlator" ? "found across partitions" : "found by a worker"}</Badge>}
          {evidence > 0 && <span className="hint">{evidence} evidence events</span>}
          {Array.isArray(d.atlas) && (d.atlas as string[]).map((t) => <Badge key={t} tone="info">{t}</Badge>)}
        </div>
        {open && <JsonView title="Alert detail" value={d} />}
      </div>
    </li>
  );
}

function NoteForm({ incidentId }: { incidentId: string }) {
  const toast = useToast();
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!body.trim()) return;
    setBusy(true);
    try {
      await rpc("addIncidentNote", { id: incidentId, body: body.trim() });
      setBody("");
      invalidate((k) => k === `incident:${incidentId}`);
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="note-form" onSubmit={onSubmit}>
      <label htmlFor="note-body" className="sr-only">
        Add a note
      </label>
      <textarea id="note-body" rows={3} maxLength={4000} value={body} placeholder="What did you check, and what did you find?" onChange={(e) => setBody(e.target.value)} />
      <div className="row end">
        <span className="hint">{body.length}/4000</span>
        <Button variant="primary" type="submit" busy={busy} disabled={!body.trim()}>
          Add note
        </Button>
      </div>
    </form>
  );
}
