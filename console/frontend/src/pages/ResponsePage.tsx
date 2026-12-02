import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { DataTable, type Column } from "../components/DataTable";
import { EventDrawer } from "../components/EventDrawer";
import { useConfirm, useToast } from "../components/overlays";
import { Badge, Button, Empty, ErrorNote, Field, Notice, PageHeader, Panel, Severity, Skeleton, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fullTime, label } from "../lib/format";
import { useNow } from "../lib/hooks";
import { invalidate, useInfinite, useQuery } from "../lib/query";
import type { EventRow, GateBlock, Page, Quarantine } from "../lib/types";

type Tab = "quarantine" | "blocks" | "history";

export default function ResponsePage() {
  const { can } = useAuth();
  const confirm = useConfirm();
  const toast = useToast();
  useNow();
  const [tab, setTab] = useState<Tab>("quarantine");
  const [busy, setBusy] = useState<string | null>(null);
  const [openEvent, setOpenEvent] = useState<string | null>(null);

  const quarantine = useQuery<Quarantine>("quarantine", (s) => rpc("listQuarantinedTools", {}, s), { topics: ["response"] });
  const blocks = useQuery<{ blocks: GateBlock[] }>("quarantine:blocks", (s) => rpc("listGateBlocks", {}, s), { topics: ["response"] });
  const history = useInfinite<EventRow>("events:response-history", (cursor, signal) => rpc<Page<EventRow>>("listEvents", { scope: "response", limit: 50, ...(cursor ? { cursor } : {}) }, signal), { topics: ["response", "events"] });

  const refresh = () => invalidate((k) => k.startsWith("quarantine") || k === "overview" || k.startsWith("list:events"));

  async function release(tool: string) {
    const ok = await confirm({
      title: `Release ${tool}?`,
      body: (
        <p>
          Agents will be able to call <code>{tool}</code> again. It was quarantined because it took part in a confirmed attack. Applying the change restarts the monitored server once.
        </p>
      ),
      confirmLabel: "Release tool",
      danger: true,
    });
    if (!ok) return;
    setBusy(tool);
    try {
      await rpc("releaseQuarantine", { tools: [tool] });
      toast.ok(`${tool} is released.`);
      refresh();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  }

  async function unblock(b: GateBlock) {
    const ok = await confirm({ title: `Lift the block on this ${b.kind}?`, body: <p><code>{b.value}</code> will be allowed through the gate again.</p>, confirmLabel: "Lift block", danger: true });
    if (!ok) return;
    setBusy(b.value);
    try {
      await rpc("gateRelease", { kind: b.kind, value: b.value });
      toast.ok("Block lifted.");
      refresh();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  }

  const historyColumns: Array<Column<EventRow>> = [
    { key: "who", header: "By", width: "150px", render: (r) => <Badge tone={r.activityName === "Autonomous Response" ? "info" : "neutral"}>{r.activityName === "Autonomous Response" ? "TRACE (automatic)" : "Operator"}</Badge> },
    { key: "what", header: "Action", width: "minmax(220px, 3fr)", render: (r) => r.summary || "—" },
    { key: "tool", header: "Tool", width: "minmax(120px, 1fr)", render: (r) => (r.toolName ? <code>{r.toolName}</code> : "—") },
    { key: "sev", header: "Outcome", width: "120px", render: (r) => (r.severity === "informational" ? <Badge tone="good">done</Badge> : <Severity level={r.severity} />) },
    { key: "when", header: "When", width: "128px", align: "right", render: (r) => <time title={fullTime(r.occurredAt)}>{ago(r.occurredAt)}</time> },
  ];

  const q = quarantine.data;
  return (
    <>
      <PageHeader title="Response" subtitle="What is stopped at the gateway right now, who stopped it, and how to undo it." />
      <Tabs<Tab>
        label="Enforcement"
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "quarantine", label: "Quarantined tools", count: q?.reachable ? q.quarantined.length : undefined },
          { id: "blocks", label: "Gate blocks", count: blocks.data?.blocks.length },
          { id: "history", label: "History", count: history.total },
        ]}
      />
      <TabPanel id={tab}>
        {tab === "quarantine" &&
          (quarantine.error ? (
            <ErrorNote error={quarantine.error} onRetry={quarantine.refetch} />
          ) : !q ? (
            <Skeleton rows={4} />
          ) : !q.reachable ? (
            <Notice tone="warn">
              <strong>The gateway control service isn't answering</strong>, so the current policy can't be read or changed from here. ({q.error}) <Link to="/settings">See system health</Link>
            </Notice>
          ) : (
            <div className="stack">
              <Panel title="Quarantined by TRACE" hint="Tools the gateway refuses because they took part in a confirmed attack, or because an operator quarantined them. The policy is real: the calls fail at the gateway.">
                {q.quarantined.length === 0 ? (
                  <Empty title="Nothing is quarantined" icon="check" />
                ) : (
                  <ul className="rows">
                    {q.quarantined.map((t) => (
                      <li key={t}>
                        <Badge tone="bad" icon="lock">
                          blocked
                        </Badge>
                        <code className="strong">{t}</code>
                        <Link className="hint" to={`/alerts?q=${encodeURIComponent(t)}`}>
                          alerts for this tool
                        </Link>
                        <span className="grow" />
                        {can("trace", "admin") ? (
                          <Button small icon="unlock" busy={busy === t} onClick={() => void release(t)}>
                            Release
                          </Button>
                        ) : (
                          <span className="hint">Only an administrator can release.</span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
              {can("trace", "escalate") && <QuarantineForm onDone={refresh} />}
              <Panel title="Always forbidden" hint="Set in the baseline policy. TRACE never changes these and they can't be released from the console.">
                {q.baselineForbidden.length === 0 ? <p className="hint">The baseline policy forbids no tools.</p> : <div className="tags">{q.baselineForbidden.map((t) => <Badge key={t}>{t}</Badge>)}</div>}
              </Panel>
            </div>
          ))}

        {tab === "blocks" && (
          <div className="stack">
            <Panel
              title="Blocks ordered from this console"
              hint="A block stops one session, one destination (an address or host) or one tool at its next call, and restarts nothing. The gate keeps blocks in memory, so this list is rebuilt from the console's own record of what was ordered and lifted."
            >
              {blocks.error ? (
                <ErrorNote error={blocks.error} onRetry={blocks.refetch} />
              ) : !blocks.data ? (
                <Skeleton rows={3} />
              ) : blocks.data.blocks.length === 0 ? (
                <Empty title="No blocks in force" icon="check" />
              ) : (
                <ul className="rows">
                  {blocks.data.blocks.map((b) => (
                    <li key={`${b.kind}:${b.value}`}>
                      <Badge tone="bad">{b.kind}</Badge>
                      <code className="strong">{b.value}</code>
                      <span className="hint">
                        {b.reason} · {b.operator} · <time title={fullTime(b.at)}>{ago(b.at)}</time>
                      </span>
                      <span className="grow" />
                      {can("trace", "admin") && (
                        <Button small icon="unlock" busy={busy === b.value} onClick={() => void unblock(b)}>
                          Lift
                        </Button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            {can("trace", "escalate") && <BlockForm onDone={refresh} />}
          </div>
        )}

        {tab === "history" && (
          <DataTable
            label="Response history"
            noun="action"
            columns={historyColumns}
            rows={history.items}
            rowKey={(r) => r.id}
            onOpen={(r) => setOpenEvent(r.id)}
            selectedKey={openEvent}
            loading={history.loading}
            error={history.error}
            onRetry={history.refresh}
            total={history.total}
            hasMore={history.hasMore}
            loadingMore={history.loadingMore}
            onLoadMore={history.loadMore}
            pendingCount={history.pendingCount}
            onShowPending={history.showPending}
            empty={<Empty title="No response actions yet">Quarantines, releases and blocks are listed here, whether TRACE or a person made them.</Empty>}
          />
        )}
      </TabPanel>
      <EventDrawer id={openEvent} onClose={() => setOpenEvent(null)} onOpen={setOpenEvent} />
    </>
  );
}

function QuarantineForm({ onDone }: { onDone: () => void }) {
  const toast = useToast();
  const confirm = useConfirm();
  const [tool, setTool] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = /^[A-Za-z0-9_-]{1,100}$/.test(tool) && reason.trim().length >= 3;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!valid) return;
    if (!(await confirm({ title: `Quarantine ${tool}?`, body: <p>The gateway will refuse every call to <code>{tool}</code>. Applying the policy restarts the monitored server once.</p>, confirmLabel: "Quarantine tool", danger: true }))) return;
    setBusy(true);
    try {
      await rpc("quarantineTools", { tools: [tool], reason: reason.trim() });
      toast.ok(`${tool} is quarantined.`);
      setTool("");
      setReason("");
      onDone();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title="Quarantine a tool yourself">
      <form className="form-row" onSubmit={onSubmit}>
        <Field label="Tool name" hint="Letters, digits, _ and -">{(id) => <input id={id} value={tool} maxLength={100} onChange={(e) => setTool(e.target.value.trim())} />}</Field>
        <Field label="Reason" hint="Recorded in the audit trail">{(id) => <input id={id} value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)} />}</Field>
        <Button variant="danger" type="submit" icon="lock" busy={busy} disabled={!valid}>
          Quarantine
        </Button>
      </form>
    </Panel>
  );
}

function BlockForm({ onDone }: { onDone: () => void }) {
  const toast = useToast();
  const [kind, setKind] = useState<GateBlock["kind"]>("session");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = value.trim().length > 0 && reason.trim().length >= 3;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!valid) return;
    setBusy(true);
    try {
      await rpc("gateBlock", { kind, value: value.trim(), reason: reason.trim() });
      toast.ok(`${label(kind)} blocked at the gate.`);
      setValue("");
      setReason("");
      onDone();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title="Block at the gate" hint="Needs the inline gate to be running in front of the gateway.">
      <form className="form-row" onSubmit={onSubmit}>
        <Field label="What to block">
          {(id) => (
            <select id={id} value={kind} onChange={(e) => setKind(e.target.value as GateBlock["kind"])}>
              <option value="session">A session</option>
              <option value="destination">A destination</option>
              <option value="tool">A tool</option>
            </select>
          )}
        </Field>
        <Field label={kind === "session" ? "Session ID" : kind === "destination" ? "Address or host" : "Tool name"}>{(id) => <input id={id} value={value} maxLength={300} onChange={(e) => setValue(e.target.value)} />}</Field>
        <Field label="Reason">{(id) => <input id={id} value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)} />}</Field>
        <Button variant="danger" type="submit" icon="lock" busy={busy} disabled={!valid}>
          Block
        </Button>
      </form>
    </Panel>
  );
}
