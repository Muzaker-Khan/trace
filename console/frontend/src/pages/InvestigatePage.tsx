import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { useToast } from "../components/overlays";
import { Badge, Button, Empty, ErrorNote, Notice, PageHeader, Panel, Severity, Skeleton, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, label } from "../lib/format";
import { invalidate, useQuery } from "../lib/query";
import type { RunResult } from "../lib/types";

type Tab = "calls" | "chains" | "injection" | "intent";

export default function InvestigatePage() {
  const { can } = useAuth();
  const toast = useToast();
  const scenarios = useQuery<{ scenarios: Record<string, string> }>("scenarios", (s) => rpc("listScenarios", {}, s), { staleMs: 120_000 });
  const last = useQuery<{ run: { at: string; by: string; result: RunResult } | null }>("lastRun", (s) => rpc("getLastRun", {}, s), { topics: ["events"] });
  const [selected, setSelected] = useState("");
  const [running, setRunning] = useState(false);
  const [tab, setTab] = useState<Tab>("calls");

  const names = Object.keys(scenarios.data?.scenarios ?? {});
  useEffect(() => {
    if (!selected && names.length) setSelected(names[0]);
  }, [selected, names]);

  async function run() {
    setRunning(true);
    try {
      await rpc("runScenario", { name: selected });
      invalidate((k) => k === "lastRun" || k.startsWith("quarantine"));
      setTab("calls");
    } catch (e) {
      toast.error(e);
    } finally {
      setRunning(false);
    }
  }

  const r = last.data?.run?.result;
  return (
    <>
      <PageHeader title="Investigate" subtitle="Send a scripted agent session through the live gateway and watch each detector's verdict on it." />

      <Panel title="Run a session" hint="The calls are real: they go through the gateway and its policy, and whatever they trigger is recorded like any other traffic.">
        {scenarios.error ? (
          <ErrorNote error={scenarios.error} onRetry={scenarios.refetch} title="The detection service isn't answering" />
        ) : !scenarios.data ? (
          <Skeleton rows={1} height={38} />
        ) : (
          <>
            <div className="row">
              <select aria-label="Scenario" value={selected} onChange={(e) => setSelected(e.target.value)} disabled={running}>
                {names.map((n) => (
                  <option key={n} value={n}>
                    {label(n)}
                  </option>
                ))}
              </select>
              {can("trace", "escalate") ? (
                <Button variant="primary" icon="play" busy={running} disabled={!selected} onClick={run}>
                  {running ? "Running through the gateway…" : "Run scenario"}
                </Button>
              ) : (
                <span className="hint">Running a scenario needs the escalate permission.</span>
              )}
            </div>
            {selected && <p className="hint">{scenarios.data.scenarios[selected]}</p>}
          </>
        )}
      </Panel>

      {last.error ? (
        <ErrorNote error={last.error} onRetry={last.refetch} />
      ) : !last.data ? (
        <Skeleton rows={5} />
      ) : !r ? (
        <Empty title="No session has been run since the backend started" icon="investigate">
          Pick a scenario above. Earlier results are still in <Link to="/alerts">Alerts</Link>.
        </Empty>
      ) : (
        <div className={running ? "dim" : ""}>
          <div className="verdict">
            <div className={`score sev-${r.iads.severity}`} aria-label={`Intent divergence score ${r.iads.score}`}>
              <span>{r.iads.score}</span>
              <small>divergence</small>
            </div>
            <div className="verdict-main">
              <h2>
                {label(r.scenario)} <Severity level={r.iads.severity} />
              </h2>
              <p>{r.iads.explanation}</p>
              <p className="hint">
                Run {ago(last.data.run!.at)} by {last.data.run!.by}
                {r.mcpServer ? ` against ${r.mcpServer}` : ""}. {r.calls.length} calls, {r.calls.filter((c) => !c.ok).length} refused or failed.
              </p>
            </div>
          </div>

          {r.calls.some((c) => !c.ok && /403|forbid|denied|blocked/i.test(c.error ?? "")) && (
            <Notice tone="good">
              The gateway refused {r.calls.filter((c) => !c.ok).length} of these calls. See what is blocked in <Link to="/response">Response</Link>.
            </Notice>
          )}

          <Tabs<Tab>
            label="Session result"
            active={tab}
            onChange={setTab}
            tabs={[
              { id: "calls", label: "Tool calls", count: r.calls.length },
              { id: "chains", label: "Attack chains", count: r.chainAlerts.length },
              { id: "injection", label: "Injected content", count: r.responseInjections?.length ?? 0 },
              { id: "intent", label: "Intent vs action" },
            ]}
          />
          <TabPanel id={tab}>
            {tab === "calls" && (
              <ol className="calls">
                {r.calls.map((c, i) => (
                  <li key={i} className={c.ok ? "" : "failed"}>
                    <span className="calls-n">{i + 1}</span>
                    <div className="calls-main">
                      <div className="row">
                        <code className="strong">{c.tool}</code>
                        <Badge tone={c.ok ? "good" : "bad"}>{c.ok ? "allowed" : "refused"}</Badge>
                      </div>
                      <pre className="args">{JSON.stringify(c.arguments)}</pre>
                      {c.error && <p className="calls-error">{c.error}</p>}
                    </div>
                  </li>
                ))}
              </ol>
            )}

            {tab === "chains" &&
              (r.chainAlerts.length === 0 ? (
                <Empty title="No dangerous chain in this session" icon="check" />
              ) : (
                <div className="cards">
                  {r.chainAlerts.map((a, i) => (
                    <article key={i} className="card">
                      <header>
                        <Severity level={a.severity} />
                        <strong>{a.name}</strong>
                      </header>
                      <p className="chain">
                        <code>{a.firstTool}</code>
                        <span aria-hidden="true">→</span>
                        <code>{a.secondTool}</code>
                      </p>
                      <p className="muted">{a.evidence}</p>
                    </article>
                  ))}
                </div>
              ))}

            {tab === "injection" &&
              ((r.responseInjections ?? []).length === 0 ? (
                <Empty title="No injected instructions in any tool response" icon="check" />
              ) : (
                <>
                  <p className="hint above-table">
                    Instructions found in what tools <em>returned</em>. A scan of these servers finds nothing, because their descriptions are honest: the payload arrives with the data.
                  </p>
                  <div className="cards">
                    {(r.responseInjections ?? []).map((x, i) => (
                      <article key={i} className="card">
                        <header>
                          <Severity level={x.severity} />
                          <code className="strong">{x.toolName}</code>
                          <span className="hint">
                            {x.categories.join(" + ")} · confidence {Math.round(x.confidence * 100)}%
                          </span>
                        </header>
                        <p>{x.reason}</p>
                        <pre className="quote">{x.excerpt}</pre>
                      </article>
                    ))}
                  </div>
                </>
              ))}

            {tab === "intent" && (
              <div className="grid-3">
                <ToolList title="Tools the stated task needs" tools={r.iads.expectedTools} />
                <ToolList title="Tools actually called" tools={r.iads.actualTools} />
                <ToolList title="Called but outside the task" tools={r.iads.divergentTools} bad />
                {r.baselineDeviations.length > 0 && (
                  <Panel title="New for this server" hint="Not seen in this server's history. Context, not an accusation.">
                    <ul className="plain">
                      {r.baselineDeviations.map((d) => (
                        <li key={d}>{d}</li>
                      ))}
                    </ul>
                  </Panel>
                )}
              </div>
            )}
          </TabPanel>
        </div>
      )}
    </>
  );
}

function ToolList({ title, tools, bad }: { title: string; tools: string[]; bad?: boolean }) {
  return (
    <Panel title={title}>
      {tools.length === 0 ? (
        <p className="hint">None.</p>
      ) : (
        <div className="tags">
          {tools.map((t) => (
            <Badge key={t} tone={bad ? "bad" : "neutral"}>
              {t}
            </Badge>
          ))}
        </div>
      )}
    </Panel>
  );
}
