import { useState } from "react";

import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, clock, fullTime } from "../lib/format";
import { invalidate, useQuery } from "../lib/query";
import type { EventDetail } from "../lib/types";
import { JsonView } from "./JsonView";
import { Drawer, useConfirm, useToast } from "./overlays";
import { Button, ErrorNote, Facts, Severity, Skeleton, TabPanel, Tabs } from "./ui";

type Tab = "summary" | "around" | "raw";

/** Everything about one event, beside the list it was opened from. */
export function EventDrawer({ id, onClose, onOpen }: { id: string | null; onClose: () => void; onOpen: (id: string) => void }) {
  const [tab, setTab] = useState<Tab>("summary");
  const detail = useQuery<EventDetail>(id ? `event:${id}` : null, (s) => rpc("getEvent", { id }, s), { staleMs: 60_000 });
  const e = detail.data?.event;

  return (
    <Drawer
      open={Boolean(id)}
      onClose={onClose}
      title={e ? e.activityName : "Event"}
      subtitle={
        e && (
          <>
            <Severity level={e.severity} /> · <span title={fullTime(e.occurredAt)}>{ago(e.occurredAt)}</span>
          </>
        )
      }
    >
      {detail.error ? (
        <ErrorNote error={detail.error} onRetry={detail.refetch} />
      ) : !detail.data || !e ? (
        <Skeleton rows={8} height={28} />
      ) : (
        <>
          <Tabs<Tab>
            label="Event detail"
            active={tab}
            onChange={setTab}
            tabs={[
              { id: "summary", label: "Summary" },
              { id: "around", label: "Around it", count: detail.data.around.length },
              { id: "raw", label: "Raw event" },
            ]}
          />
          <TabPanel id={tab}>
            {tab === "summary" && <Summary detail={detail.data} onDone={onClose} />}
            {tab === "around" && <Around detail={detail.data} onOpen={onOpen} />}
            {tab === "raw" && <JsonView value={e.raw} />}
          </TabPanel>
        </>
      )}
    </Drawer>
  );
}

function Summary({ detail, onDone }: { detail: EventDetail; onDone: () => void }) {
  const { can } = useAuth();
  const confirm = useConfirm();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const e = detail.event;
  const raw = (e.raw ?? {}) as Record<string, unknown>;
  const text = (k: string) => (typeof raw[k] === "string" ? (raw[k] as string) : null);

  async function quarantine() {
    if (!e.toolName) return;
    const ok = await confirm({
      title: `Quarantine ${e.toolName}?`,
      body: (
        <p>
          The gateway will refuse every call to <code>{e.toolName}</code> from now on. Applying the policy restarts the monitored server once. An administrator can release it later from Response.
        </p>
      ),
      confirmLabel: "Quarantine tool",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await rpc("quarantineTools", { tools: [e.toolName], reason: `from ${e.activityName} ${e.id}` });
      toast.ok(`${e.toolName} is quarantined.`);
      invalidate((k) => k.startsWith("quarantine") || k === "overview");
      onDone();
    } catch (err) {
      toast.error(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      {e.summary && !text("explanation") && <p className="lead">{e.summary}</p>}
      <Facts
        items={[
          { label: "Severity", value: <Severity level={e.severity} /> },
          { label: "Type", value: e.activityName },
          { label: "Tool", value: e.toolName ? <code>{e.toolName}</code> : null },
          { label: "MCP server", value: e.mcpServer },
          { label: "Occurred", value: fullTime(e.occurredAt) },
          { label: "Scenario", value: text("scenario") },
          { label: "Event ID", value: <code>{e.id}</code> },
        ]}
      />

      {text("explanation") && (
        <section>
          <h3>Why this was raised</h3>
          <p>{text("explanation")}</p>
        </section>
      )}

      {e.activityName === "Tool Contract Drift" && (
        <section>
          <h3>What changed in the tool's description</h3>
          <div className="diff">
            <div>
              <span className="diff-label">Approved</span>
              <pre>{text("previousDescription")}</pre>
            </div>
            <div>
              <span className="diff-label diff-new">Now</span>
              <pre>{text("currentDescription")}</pre>
            </div>
          </div>
        </section>
      )}

      {e.activityName === "Response Injection" && (
        <section>
          <h3>What the tool returned</h3>
          {/* Attacker-written text: shown as plain text, never as markup. */}
          <pre className="quote">{text("excerpt")}</pre>
          <p className="hint">
            {Array.isArray(raw.categories) ? (raw.categories as unknown[]).map(String).join(" + ") : ""}
            {typeof raw.confidence === "number" ? ` · confidence ${Math.round(raw.confidence * 100)}%` : ""}
          </p>
        </section>
      )}

      {e.activityName === "Runtime Chain Alert" && (
        <section>
          <h3>The chain</h3>
          <p className="chain">
            <code>{text("firstTool")}</code>
            <span aria-hidden="true">→</span>
            <code>{text("secondTool")}</code>
          </p>
          <p>{text("evidence")}</p>
        </section>
      )}

      {e.activityName === "IADS Score" && (
        <section>
          <h3>Intent against action</h3>
          <Facts
            items={[
              { label: "Score", value: String(raw.score ?? "—") },
              { label: "Expected tools", value: Array.isArray(raw.expectedTools) ? (raw.expectedTools as string[]).join(", ") || "none" : null },
              { label: "Actual tools", value: Array.isArray(raw.actualTools) ? (raw.actualTools as string[]).join(", ") || "none" : null },
              { label: "Outside the intent", value: Array.isArray(raw.divergentTools) ? (raw.divergentTools as string[]).join(", ") || "none" : null },
            ]}
          />
        </section>
      )}

      {e.toolName && can("trace", "escalate") && !["Autonomous Response", "Operator Response", "Tool Execution"].includes(e.activityName) && (
        <div className="row">
          <Button variant="danger" icon="lock" busy={busy} onClick={quarantine}>
            Quarantine {e.toolName}
          </Button>
        </div>
      )}
    </div>
  );
}

function Around({ detail, onOpen }: { detail: EventDetail; onOpen: (id: string) => void }) {
  const here = new Date(detail.event.occurredAt).getTime();
  const rows = [...detail.around.map((a) => ({ ...a, self: false })), { ...detail.event, self: true }].sort((a, b) => new Date(a.occurredAt).getTime() - new Date(b.occurredAt).getTime());
  if (detail.around.length === 0) return <p className="hint">Nothing else was recorded on this server within five minutes of this event.</p>;

  return (
    <>
      <p className="hint">Everything recorded on {detail.event.mcpServer ?? "this server"} within five minutes, oldest first.</p>
      <ol className="timeline">
        {rows.map((r) => {
          const delta = Math.round((new Date(r.occurredAt).getTime() - here) / 1000);
          return (
            <li key={r.id} className={r.self ? "self" : ""}>
              <span className={`timeline-dot sev-${r.severity}`} aria-hidden="true" />
              <div className="timeline-main">
                <div className="timeline-top">
                  {r.self ? <strong>{r.activityName} (this event)</strong> : <button type="button" className="link" onClick={() => onOpen(r.id)}>{r.activityName}</button>}
                  <span className="hint" title={fullTime(r.occurredAt)}>
                    {clock(r.occurredAt)}
                    {!r.self && ` · ${delta > 0 ? "+" : ""}${delta}s`}
                  </span>
                </div>
                <div className="timeline-sub">
                  {r.toolName && <code>{r.toolName}</code>} {r.summary}
                </div>
              </div>
            </li>
          );
        })}
      </ol>
    </>
  );
}
