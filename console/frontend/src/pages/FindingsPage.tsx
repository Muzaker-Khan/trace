import { useMemo, useState } from "react";

import { DataTable, type Column } from "../components/DataTable";
import { ChipFilter, FilterBar, SearchBox } from "../components/FilterBar";
import { Drawer } from "../components/overlays";
import { Badge, CopyButton, Empty, Facts, PageHeader, Severity, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { ago, fullTime, shortHash } from "../lib/format";
import { useUrlState } from "../lib/hooks";
import { useQuery } from "../lib/query";
import { SEVERITIES, type Finding, type ToolContract } from "../lib/types";

type Tab = "findings" | "fingerprints";
type FindingRow = Finding & { key: string };

export default function FindingsPage() {
  const url = useUrlState();
  const tab: Tab = url.get("tab") === "fingerprints" ? "fingerprints" : "findings";
  const q = url.get("q").toLowerCase();
  const severities = url.list("sev");
  const [openFinding, setOpenFinding] = useState<FindingRow | null>(null);
  const [openContract, setOpenContract] = useState<ToolContract | null>(null);

  // A scan interrogates the live MCP servers, so it is slower than a database
  // read and is kept for a minute.
  const findings = useQuery<{ findings: Finding[]; bySeverity: Record<string, number>; scannedAt: string }>("findings", (s) => rpc("listFindings", {}, s), { staleMs: 60_000 });
  const contracts = useQuery<{ contracts: ToolContract[] }>("contracts", (s) => rpc("listToolContracts", {}, s), { staleMs: 30_000, topics: ["events"] });

  const rows = useMemo<FindingRow[]>(
    () =>
      (findings.data?.findings ?? [])
        .map((f, i) => ({ ...f, key: `${i}` }))
        .filter((f) => (severities.length === 0 || severities.includes(f.severity)) && (!q || [f.target, f.tool_name, f.category, f.source, f.evidence].some((v) => v?.toLowerCase().includes(q)))),
    [findings.data, q, severities.join()] // eslint-disable-line react-hooks/exhaustive-deps
  );
  const contractRows = useMemo(
    () => (contracts.data?.contracts ?? []).filter((c) => !q || [c.mcpServer, c.toolName, c.description].some((v) => v.toLowerCase().includes(q))),
    [contracts.data, q]
  );

  const findingColumns: Array<Column<FindingRow>> = [
    { key: "sev", header: "Severity", width: "112px", render: (r) => <Severity level={r.severity} /> },
    { key: "cat", header: "Category", width: "minmax(150px, 1.2fr)", render: (r) => r.category },
    { key: "tool", header: "Tool", width: "minmax(120px, 1fr)", render: (r) => (r.tool_name ? <code>{r.tool_name}</code> : "—") },
    { key: "target", header: "Server", width: "minmax(120px, 1fr)", render: (r) => r.target },
    { key: "evidence", header: "Evidence", width: "minmax(220px, 2.6fr)", render: (r) => <span className="muted">{r.evidence}</span> },
    { key: "source", header: "Found by", width: "132px", render: (r) => <Badge>{r.source}</Badge> },
  ];
  const contractColumns: Array<Column<ToolContract>> = [
    { key: "tool", header: "Tool", width: "minmax(140px, 1.2fr)", render: (r) => <code>{r.toolName}</code> },
    { key: "server", header: "Server", width: "minmax(140px, 1.2fr)", render: (r) => r.mcpServer },
    { key: "state", header: "Contract", width: "190px", render: (r) => (r.changeCount > 0 ? <Badge tone="bad" icon="incident">changed {r.changeCount}× after approval</Badge> : <Badge tone="good" icon="check">unchanged</Badge>) },
    { key: "hash", header: "Fingerprint", width: "150px", render: (r) => <code title={r.descriptionHash}>{shortHash(r.descriptionHash)}</code> },
    { key: "first", header: "First seen", width: "128px", align: "right", render: (r) => <time title={fullTime(r.firstSeenAt)}>{ago(r.firstSeenAt)}</time> },
    { key: "last", header: "Last checked", width: "128px", align: "right", render: (r) => <time title={fullTime(r.lastSeenAt)}>{ago(r.lastSeenAt)}</time> },
  ];

  return (
    <>
      <PageHeader
        title="Findings"
        subtitle={
          findings.data
            ? `Static analysis of the monitored MCP servers. Last scanned ${ago(findings.data.scannedAt)}.`
            : "Static analysis of the monitored MCP servers: risky capabilities, poisoned tool descriptions and vulnerable packages."
        }
      />
      <Tabs<Tab>
        label="Static analysis"
        active={tab}
        onChange={(id) => url.set({ tab: id === "findings" ? null : id, q: null, sev: null })}
        tabs={[
          { id: "findings", label: "Scan findings", count: findings.data?.findings.length },
          { id: "fingerprints", label: "Tool fingerprints", count: contracts.data?.contracts.length },
        ]}
      />
      <TabPanel id={tab}>
        <FilterBar active={Boolean(q || severities.length)} onClear={() => url.set({ q: null, sev: null })}>
          <SearchBox value={url.get("q")} onChange={(v) => url.set({ q: v || null })} placeholder={tab === "findings" ? "Search tool, server, category or evidence" : "Search tool, server or description"} />
          {tab === "findings" && <ChipFilter label="Severity" options={SEVERITIES} selected={severities} onChange={(v) => url.set({ sev: v })} render={(s) => <Severity level={s} />} />}
        </FilterBar>

        {tab === "findings" ? (
          <DataTable
            label="Scan findings"
            columns={findingColumns}
            rows={rows}
            rowKey={(r) => r.key}
            onOpen={setOpenFinding}
            loading={findings.loading}
            error={findings.error}
            onRetry={findings.refetch}
            empty={<Empty title={findings.data?.findings.length ? "Nothing matches these filters" : "No findings"} icon={findings.data?.findings.length ? "info" : "check"}>{findings.data?.findings.length ? "" : "The scanner found nothing to report on the monitored servers."}</Empty>}
          />
        ) : (
          <>
            <p className="hint above-table">
              TRACE records each tool's description the first time it sees it. A server can rewrite that description later and an agent will follow the new text without asking, so a changed fingerprint on a known tool raises a critical alert.
            </p>
            <DataTable
              label="Tool fingerprints"
              columns={contractColumns}
              rows={contractRows}
              rowKey={(r) => r.id}
              onOpen={setOpenContract}
              loading={contracts.loading}
              error={contracts.error}
              onRetry={contracts.refetch}
              empty={<Empty title="No tools fingerprinted yet">Fingerprints are taken when the scanner first reaches a server.</Empty>}
            />
          </>
        )}
      </TabPanel>

      <Drawer open={Boolean(openFinding)} onClose={() => setOpenFinding(null)} title={openFinding?.category ?? "Finding"} subtitle={openFinding && <Severity level={openFinding.severity} />}>
        {openFinding && (
          <div className="stack">
            <Facts
              items={[
                { label: "Tool", value: openFinding.tool_name ? <code>{openFinding.tool_name}</code> : null },
                { label: "MCP server", value: openFinding.target },
                { label: "Found by", value: openFinding.source },
                { label: "Score", value: openFinding.score == null ? null : String(openFinding.score) },
              ]}
            />
            <section>
              <h3>Evidence</h3>
              <pre className="quote">{openFinding.evidence}</pre>
            </section>
          </div>
        )}
      </Drawer>

      <Drawer open={Boolean(openContract)} onClose={() => setOpenContract(null)} title={openContract?.toolName ?? "Tool"} subtitle={openContract?.mcpServer}>
        {openContract && (
          <div className="stack">
            <Facts
              items={[
                { label: "Contract", value: openContract.changeCount > 0 ? `Changed ${openContract.changeCount} time${openContract.changeCount === 1 ? "" : "s"} after approval` : "Unchanged since first seen" },
                { label: "First seen", value: fullTime(openContract.firstSeenAt) },
                { label: "Last checked", value: fullTime(openContract.lastSeenAt) },
                { label: "Fingerprint", value: <code className="wrap">{openContract.descriptionHash}</code> },
              ]}
            />
            <section>
              <div className="row between">
                <h3>Current description</h3>
                <CopyButton text={openContract.description} />
              </div>
              <pre className="quote">{openContract.description}</pre>
            </section>
          </div>
        )}
      </Drawer>
    </>
  );
}
