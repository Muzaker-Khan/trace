import { useState } from "react";

import { BarChart, LineChart, type Series } from "../components/Charts";
import { DataTable, type Column } from "../components/DataTable";
import { JsonView } from "../components/JsonView";
import { Drawer, useConfirm, useToast } from "../components/overlays";
import { Badge, Button, Empty, ErrorNote, Facts, Notice, PageHeader, Panel, Severity, Skeleton, Stat, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fullTime, label, num } from "../lib/format";
import { useUrlState } from "../lib/hooks";
import { invalidate, useQuery } from "../lib/query";
import type { BenchDoc, BenchRecord, EngineAlert, EngineStatus, EngineWorker } from "../lib/types";

type Tab = "cluster" | "alerts" | "results";
const WORKER_COLORS = ["var(--c1)", "var(--c3)", "var(--c4)", "var(--c5)", "var(--c6)", "var(--c2)"];

export default function EnginePage() {
  const { can } = useAuth();
  const url = useUrlState();
  const toast = useToast();
  const confirm = useConfirm();
  const tab: Tab = (["cluster", "alerts", "results"] as const).find((t) => t === url.get("tab")) ?? "cluster";
  const [rate, setRate] = useState(1500);
  const [busy, setBusy] = useState(false);
  const [openAlert, setOpenAlert] = useState<EngineAlert | null>(null);

  // The cluster view is a live picture, so it refreshes every two seconds —
  // but only while this tab of the page is showing and the browser tab is
  // visible. The other tabs don't pay for it.
  const status = useQuery<EngineStatus>("engine:status", (s) => rpc("getEngineStatus", {}, s), { staleMs: 2000, refetchMs: tab === "cluster" ? 2000 : 15_000 });
  const alerts = useQuery<{ alerts: EngineAlert[] }>(tab === "alerts" && status.data?.reachable ? "engine:alerts" : null, (s) => rpc("listEngineAlerts", { limit: 200 }, s), { staleMs: 3000, refetchMs: 3000 });
  const bench = useQuery<{ runs: string[]; latest: BenchDoc | null; verification: BenchDoc | null }>(tab === "results" ? "engine:bench" : null, (s) => rpc("getBenchmarkResults", {}, s), { staleMs: 60_000 });
  const benchState = useQuery<{ running: boolean; log_tail: string }>(tab === "results" ? "engine:benchstate" : null, (s) => rpc("getBenchmarkStatus", {}, s), { staleMs: 3000, refetchMs: 4000 });

  async function act(what: string, fn: () => Promise<unknown>) {
    setBusy(true);
    try {
      await fn();
      toast.ok(what);
      invalidate((k) => k.startsWith("engine:"));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  async function crash(w: EngineWorker) {
    if (!(await confirm({ title: `Crash worker ${w.id}?`, body: <p>The worker process exits at once with no cleanup. Its {w.partitions.length} partitions should be taken over by the others from the last checkpoint. This is a fault-injection test.</p>, confirmLabel: "Crash worker", danger: true }))) return;
    await act(`Told ${w.id} to crash.`, () => rpc("killEngineWorker", { worker: w.id }));
  }

  const s = status.data;
  const workers = s?.workers ?? [];
  const workerIndex = new Map(workers.map((w, i) => [w.id, i]));

  const workerColumns: Array<Column<EngineWorker>> = [
    { key: "id", header: "Worker", width: "minmax(180px, 2fr)", render: (w) => <span className="row"><i className="swatch" style={{ background: WORKER_COLORS[(workerIndex.get(w.id) ?? 0) % WORKER_COLORS.length] }} /><code>{w.id}</code></span> },
    { key: "state", header: "State", width: "140px", render: (w) => <Badge tone={w.alive ? "good" : "bad"}>{w.alive ? "alive" : `silent ${w.heartbeat_age_s}s`}</Badge> },
    { key: "parts", header: "Partitions", width: "100px", align: "right", render: (w) => w.partitions.length },
    { key: "events", header: "Events", width: "110px", align: "right", render: (w) => num(w.events) },
    { key: "busy", header: "Busy (s)", width: "100px", align: "right", render: (w) => w.busy_s },
    { key: "take", header: "Takeovers", width: "100px", align: "right", render: (w) => w.takeovers },
    { key: "ckpt", header: "Checkpoints", width: "110px", align: "right", render: (w) => num(w.checkpoints) },
    ...(can("trace", "admin")
      ? [{ key: "act", header: "", width: "90px", align: "right" as const, render: (w: EngineWorker) => (w.alive ? <Button small variant="danger" disabled={busy} onClick={() => void crash(w)}>Crash</Button> : null) }]
      : []),
  ];

  const alertColumns: Array<Column<EngineAlert>> = [
    { key: "sev", header: "Severity", width: "112px", render: (a) => <Severity level={a.sev} /> },
    { key: "rule", header: "Rule", width: "minmax(170px, 1.4fr)", render: (a) => label(a.rule) },
    { key: "key", header: "About", width: "minmax(200px, 2fr)", render: (a) => <code>{a.key}</code> },
    { key: "by", header: "Found by", width: "170px", render: (a) => <Badge tone={a.o === "correlator" ? "info" : "neutral"}>{a.o === "correlator" ? "across partitions" : "one worker"}</Badge> },
    { key: "atlas", header: "ATLAS", width: "minmax(110px, 1fr)", render: (a) => (a.d.atlas ?? []).join(", ") || "—" },
    { key: "lat", header: "Latency", width: "96px", align: "right", render: (a) => (a.i && a.sk ? `${Math.max(0, Math.round((a.sk - a.i) * 1000))} ms` : "—") },
  ];

  return (
    <>
      <PageHeader title="Correlation engine" subtitle="Follows attacks that span sessions and agents. Telemetry is split into partitions, each owned by one worker; a correlator joins what they find." />
      <Tabs<Tab>
        label="Engine"
        active={tab}
        onChange={(id) => url.set({ tab: id === "cluster" ? null : id })}
        tabs={[
          { id: "cluster", label: "Cluster" },
          { id: "alerts", label: "Live alerts", count: alerts.data?.alerts.length },
          { id: "results", label: "Measured results" },
        ]}
      />
      <TabPanel id={tab}>
        {status.error ? (
          <ErrorNote error={status.error} onRetry={status.refetch} />
        ) : !s ? (
          <Skeleton rows={6} />
        ) : !s.reachable && tab !== "results" ? (
          <Empty title="The correlation engine isn't running" icon="engine">
            {s.error} Start it with <code>engine/start-engine.sh</code>.
          </Empty>
        ) : tab === "cluster" ? (
          <div className="stack">
            <Panel
              title="Generated load"
              hint="Feeds the engine labelled synthetic traffic to exercise it. This is a test load, kept out of incidents."
              actions={<Badge tone={s.router?.running ? "good" : "neutral"}>{s.router?.running ? `on · ${num(s.router.rate)} events/s` : "off"}</Badge>}
            >
              {can("trace", "escalate") ? (
                <div className="row">
                  <label className="inline-field">
                    Events per second
                    <input type="number" min={100} max={20000} step={100} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
                  </label>
                  <Button variant="primary" icon="play" busy={busy} disabled={!Number.isInteger(rate) || rate < 100 || rate > 20000} onClick={() => void act(`Generated load set to ${num(rate)} events/s.`, () => rpc("startLiveStream", { rate }))}>
                    {s.router?.running ? "Set rate" : "Start"}
                  </Button>
                  <Button icon="stop" disabled={busy || !s.router?.running} onClick={() => void act("Generated load stopped.", () => rpc("stopLiveStream"))}>
                    Stop
                  </Button>
                </div>
              ) : (
                <p className="hint">Starting or stopping the load needs the escalate permission.</p>
              )}
              {s.router?.error && <Notice tone="bad">{s.router.error}</Notice>}
            </Panel>

            <div className="stats">
              <Stat label="Workers alive" value={workers.filter((w) => w.alive).length} tone={workers.some((w) => !w.alive) ? "warn" : undefined} />
              <Stat label="Events routed" value={num(s.router?.sent ?? 0)} />
              <Stat label="Alerts published" value={num(s.correlator?.alerts_published ?? 0)} />
              <Stat label="Facts joined" value={num(s.correlator?.facts_in ?? 0)} sub="by the correlator" />
              <Stat label="Duplicates dropped" value={num(s.correlator?.duplicate_alerts ?? 0)} sub="at the sink" />
              <Stat label="Largest backlog" value={num(Math.max(0, ...(s.lag_entries ?? [0])))} sub="entries in one partition" />
              <Stat label="Gateway audit events" value={s.collector ? num(s.collector.events) : "—"} sub={s.collector ? `${num(s.collector.denied)} denied` : "collector off"} />
            </div>

            <Panel title="Who owns each partition" hint={`Plan: ${s.plan?.strategy ?? "—"} by ${s.plan?.partition_key ?? "—"}. A dashed cell has no owner and is waiting to be taken over.`}>
              <div className="partitions">
                {(s.owners ?? []).map((owner, p) => {
                  const idx = owner ? workerIndex.get(owner) : undefined;
                  return (
                    <div key={p} className={`partition${owner ? "" : " unowned"}`} style={idx !== undefined ? { background: WORKER_COLORS[idx % WORKER_COLORS.length] } : undefined} title={`Partition ${p}: ${owner ?? "no owner"} · backlog ${s.lag_entries?.[p] ?? 0}`}>
                      {p}
                    </div>
                  );
                })}
              </div>
            </Panel>

            <DataTable label="Workers" columns={workerColumns} rows={workers} rowKey={(w) => w.id} empty={<Empty title="No workers registered">Start them with <code>engine/start-engine.sh</code>.</Empty>} />
          </div>
        ) : tab === "alerts" ? (
          <DataTable
            label="Live correlated alerts"
            columns={alertColumns}
            rows={alerts.data?.alerts ?? []}
            rowKey={(a) => a.id}
            onOpen={setOpenAlert}
            selectedKey={openAlert?.id}
            loading={alerts.loading}
            error={alerts.error}
            onRetry={alerts.refetch}
            empty={<Empty title="No alerts in the engine's stream">Start the generated load, or run a scenario from Investigate.</Empty>}
          />
        ) : (
          <Results bench={bench.data?.latest ?? null} verification={bench.data?.verification ?? null} loading={bench.loading} error={bench.error} state={benchState.data ?? null} canRun={can("trace", "edit")} busy={busy} onRun={() => void act("Benchmark started.", () => rpc("runBenchmark", { preset: "quick" }))} />
        )}
      </TabPanel>

      <Drawer open={Boolean(openAlert)} onClose={() => setOpenAlert(null)} title={openAlert ? label(openAlert.rule) : "Alert"} subtitle={openAlert && <Severity level={openAlert.sev} />}>
        {openAlert && (
          <div className="stack">
            <Facts
              items={[
                { label: "About", value: <code className="wrap">{openAlert.key}</code> },
                { label: "Found by", value: openAlert.o === "correlator" ? "The correlator, joining facts from several partitions" : "One partition's worker" },
                { label: "Event time", value: fullTime(openAlert.ts * 1000) },
                { label: "Evidence events", value: String(openAlert.e?.length ?? 0) },
                { label: "ATLAS", value: (openAlert.d.atlas ?? []).join(", ") || null },
                { label: "Alert ID", value: <code className="wrap">{openAlert.id}</code> },
              ]}
            />
            <JsonView title="Alert detail" value={{ ...openAlert.d, evidence: openAlert.e }} />
          </div>
        )}
      </Drawer>
    </>
  );
}

function Results({ bench, verification, loading, error, state, canRun, busy, onRun }: {
  bench: BenchDoc | null;
  verification: BenchDoc | null;
  loading: boolean;
  error: unknown;
  state: { running: boolean; log_tail: string } | null;
  canRun: boolean;
  busy: boolean;
  onRun: () => void;
}) {
  if (error) return <ErrorNote error={error} />;
  if (loading) return <Skeleton rows={6} />;

  const recs = bench?.records ?? [];
  const e1 = recs.filter((r) => r.experiment === "E1");
  const modes = [...new Set(e1.map((r) => r.mode))];
  const wMax = Math.max(0, ...e1.map((r) => r.workers));
  const top = e1.filter((r) => r.workers === wMax && r.mode === (modes.includes("parallel") ? "parallel" : modes[0]));
  const e5 = recs.filter((r) => r.experiment === "E5" && r.extra?.recovery);
  const e7 = (verification?.records ?? []).filter((r) => r.experiment === "E7");
  const base = recs.find((r) => r.experiment === "baseline");
  const env = bench?.environment ?? {};

  return (
    <div className="stack">
      <Panel
        title="Benchmark runs"
        hint="Every timed run starts in a fresh process and is checked against the sequential reference before any speed is reported."
        actions={
          canRun && (
            <Button icon="play" busy={busy || state?.running} onClick={onRun}>
              {state?.running ? "Benchmark running…" : "Run quick benchmark"}
            </Button>
          )
        }
      >
        {state?.running && <pre className="log">{state.log_tail}</pre>}
        {bench ? (
          <Facts
            items={[
              { label: "Run", value: <code>{bench.name}</code> },
              { label: "Preset", value: bench.preset },
              { label: "Machine", value: `${String(env.cpu ?? "unknown CPU")}, ${String(env.logical_cpus ?? "?")} logical CPUs` },
              { label: "Power", value: String(env.power ?? "not recorded") },
              { label: "Sequential baseline", value: base ? `${base.elapsed_s.toFixed(2)} s for ${num(base.events)} events` : null },
            ]}
          />
        ) : (
          <Empty title="No benchmark results yet" />
        )}
        {String(env.power ?? "").startsWith("battery") && (
          <Notice tone="warn">Measured on battery. The laptop throttles long runs more than short ones, which penalises the sequential baseline and inflates speedups. Correctness, bytes shipped and recovery results still hold; rerun on mains power before quoting speedups.</Notice>
        )}
      </Panel>

      {bench && (
        <>
          <div className="grid-2">
            {modes.map((mode) => (
              <Panel key={mode} title={`Speedup with more workers — ${mode}`}>
                <LineChart series={speedupSeries(e1.filter((r) => r.mode === mode))} xLabel="workers" yLabel="speedup" ideal />
              </Panel>
            ))}
          </div>
          <div className="grid-2">
            <Panel title={`Alerts found, against sequential (${wMax} workers)`}>
              <BarChart bars={top.map((r) => ({ label: `${r.strategy}/${r.partition_key}`, value: r.fidelity?.recall_vs_sequential ?? 0 }))} yLabel="share of alerts found" max={1} />
            </Panel>
            <Panel title={`Bytes sent to the correlator per event (${wMax} workers)`}>
              <BarChart bars={top.map((r) => ({ label: `${r.strategy}/${r.partition_key}`, value: r.comm?.workers_to_correlator_bytes_per_event ?? 0 }))} yLabel="bytes per event" />
            </Panel>
          </div>
        </>
      )}

      {e7.length > 0 && (
        <Panel title="Catching a worker that hides detections" hint={`One worker's detector suppresses its verdicts; a verifier re-checks risky content and a random share of the rest. Run ${verification?.name ?? ""}.`} flush>
          <DataTable
            label="Verification policies"
            columns={[
              { key: "p", header: "Policy", width: "minmax(180px, 2fr)", render: (r: BenchRecord) => `${r.extra?.verify?.policy ?? "none"}${r.extra?.verify && r.extra.verify.liar == null ? " (all workers honest)" : ""}` },
              { key: "o", header: "Content re-checked", width: "170px", align: "right", render: (r) => `${r.extra?.verify?.overhead_pct ?? 0}%` },
              { key: "d", header: "Disagreements raised", width: "180px", align: "right", render: (r) => r.extra?.verify?.disagreements ?? 0 },
              { key: "k", header: "Injection alerts kept", width: "180px", align: "right", render: (r) => `${Math.round((r.injection_recall ?? 0) * 100)}%` },
            ]}
            rows={e7}
            rowKey={(r) => `${r.extra?.verify?.policy}-${r.extra?.verify?.liar}`}
          />
        </Panel>
      )}

      {e5.length > 0 && (
        <Panel title="Recovering from a killed worker" hint="A worker is killed 40% of the way through the stream." flush>
          <DataTable
            label="Recovery"
            columns={[
              { key: "c", header: "Checkpoint every", width: "minmax(160px, 1.5fr)", render: (r: BenchRecord) => `${num(r.extra?.ckpt_every ?? 0)} entries` },
              { key: "r", header: "Recovery time", width: "150px", align: "right", render: (r) => (r.extra?.recovery?.recovery_s == null ? "—" : `${r.extra.recovery.recovery_s} s`) },
              { key: "e", header: "Entries replayed", width: "150px", align: "right", render: (r) => num(r.extra?.recovery?.replayed_entries ?? 0) },
              { key: "d", header: "Duplicates dropped", width: "160px", align: "right", render: (r) => num(r.correlator?.duplicate_alerts ?? 0) },
              { key: "i", header: "Same alerts as sequential", width: "210px", render: (r) => <Badge tone={r.fidelity?.identical ? "good" : "bad"}>{r.fidelity?.identical ? "yes" : "no"}</Badge> },
            ]}
            rows={e5}
            rowKey={(r) => String(r.extra?.ckpt_every)}
          />
        </Panel>
      )}
    </div>
  );
}

function speedupSeries(rows: BenchRecord[]): Series[] {
  const groups = new Map<string, Array<[number, number]>>();
  for (const r of rows) {
    const k = `${r.strategy}/${r.partition_key}`;
    groups.set(k, [...(groups.get(k) ?? []), [r.workers, r.speedup ?? 0]]);
  }
  return [...groups.entries()].map(([name, points]) => ({ name, points }));
}
