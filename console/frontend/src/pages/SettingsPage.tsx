import { useState } from "react";

import { useToast } from "../components/overlays";
import { Badge, Button, ErrorNote, Facts, Notice, PageHeader, Panel, Skeleton, TabPanel, Tabs } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, label } from "../lib/format";
import { useLiveConnected, useNow, useUrlState } from "../lib/hooks";
import { useQuery } from "../lib/query";
import type { ServiceHealth } from "../lib/types";
import { AiProviders } from "./AiProviders";
import { PasswordForm } from "./AuthPages";

type Tab = "health" | "account" | "ai" | "display";

export default function SettingsPage() {
  const url = useUrlState();
  const { can } = useAuth();
  // Managing AI providers handles API keys, so the tab is for administrators.
  const showAi = can("admin", "admin");
  const allowed: Tab[] = ["health", "account", ...(showAi ? (["ai"] as const) : []), "display"];
  const tab: Tab = allowed.find((t) => t === url.get("tab")) ?? "health";

  return (
    <>
      <PageHeader title="Settings" />
      <Tabs<Tab>
        label="Settings"
        active={tab}
        onChange={(id) => url.set({ tab: id === "health" ? null : id })}
        tabs={[
          { id: "health", label: "System health" },
          { id: "account", label: "Account" },
          ...(showAi ? [{ id: "ai" as const, label: "AI providers" }] : []),
          { id: "display", label: "Display" },
        ]}
      />
      <TabPanel id={tab}>
        {tab === "health" && <Health />}
        {tab === "account" && <Account />}
        {tab === "ai" && <AiProviders />}
        {tab === "display" && <Display />}
      </TabPanel>
    </>
  );
}

function Health() {
  const live = useLiveConnected();
  useNow(5000);
  const health = useQuery<ServiceHealth>("health", (s) => rpc("getServiceHealth", {}, s), { staleMs: 5000, refetchMs: 10_000 });

  if (health.error) return <ErrorNote error={health.error} onRetry={health.refetch} />;
  if (!health.data) return <Skeleton rows={6} height={52} />;
  const down = health.data.services.filter((s) => !s.ok);

  return (
    <div className="stack">
      {down.length === 0 ? (
        <Notice tone="good">Every part of TRACE is answering.</Notice>
      ) : (
        <Notice tone="warn">
          {down.length} of {health.data.services.length} parts aren't answering: {down.map((s) => s.name).join(", ")}. The console keeps working with what is already recorded.
        </Notice>
      )}
      {!health.data.controlTokenConfigured && (
        <Notice tone="bad">
          <strong>No control token is configured.</strong> The gateway and the engine refuse every response action until one is set, so TRACE can detect but not act.
        </Notice>
      )}
      <Panel title="Services" hint={`Checked ${ago(health.data.checkedAt)}, and again every ten seconds while this page is open.`} flush actions={<Button small icon="refresh" busy={health.refreshing} onClick={health.refetch}>Check now</Button>}>
        <ul className="services">
          {health.data.services.map((s) => (
            <li key={s.name}>
              <span className={`service-dot ${s.ok ? "ok" : "down"}`} aria-hidden="true" />
              <div className="service-main">
                <strong>{s.name}</strong>
                <span className="hint">{s.role}</span>
                {!s.ok && s.detail && <span className="service-error">{s.detail}</span>}
              </div>
              <Badge tone={s.ok ? "good" : "bad"}>{s.ok ? "answering" : "not answering"}</Badge>
              <span className="service-ms">{s.ok && s.ms > 0 ? `${s.ms} ms` : ""}</span>
            </li>
          ))}
        </ul>
      </Panel>
      <Panel title="This console">
        <Facts
          items={[
            { label: "Live updates", value: live ? "Connected. Changes appear as they happen." : "Reconnecting. Data refreshes every 15 seconds meanwhile." },
            { label: "Session", value: "Kept in a cookie this page can't read. It ends after 30 idle minutes or 12 hours, whichever comes first, unless the administrator changed those limits." },
          ]}
        />
      </Panel>
    </div>
  );
}

function Account() {
  const { user } = useAuth();
  const toast = useToast();
  if (!user) return null;
  return (
    <div className="grid-2">
      <Panel title="You">
        <Facts
          items={[
            { label: "Name", value: user.name },
            { label: "Email", value: user.email },
            { label: "Role", value: label(user.role) },
            { label: "Permissions", value: <span className="tags">{user.perms.map((p) => <Badge key={p}>{p}</Badge>)}</span> },
          ]}
        />
      </Panel>
      <Panel title="Change password" hint="Changing it signs you out everywhere else.">
        <PasswordForm onDone={(ended) => toast.ok(ended ? `Password changed. ${ended} other session${ended === 1 ? " was" : "s were"} signed out.` : "Password changed.")} />
      </Panel>
    </div>
  );
}

function Display() {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme ?? "system");
  const [density, setDensity] = useState(() => document.documentElement.dataset.density ?? "comfortable");

  function save(key: string, value: string | null) {
    try {
      if (value) localStorage.setItem(key, value);
      else localStorage.removeItem(key);
    } catch {
      /* storage unavailable: the choice lasts until reload */
    }
  }
  function pickTheme(next: string) {
    if (next === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = next;
    save("trace.theme", next === "system" ? null : next);
    setTheme(next);
  }
  function pickDensity(next: string) {
    if (next === "compact") document.documentElement.dataset.density = "compact";
    else delete document.documentElement.dataset.density;
    save("trace.density", next === "compact" ? "compact" : null);
    setDensity(next);
  }

  return (
    <Panel title="Display" hint="Saved in this browser only.">
      <div className="stack">
        <Choice label="Theme" value={theme} onChange={pickTheme} options={[["system", "Match the system"], ["dark", "Dark"], ["light", "Light"]]} />
        <Choice label="Table density" value={density} onChange={pickDensity} options={[["comfortable", "Comfortable"], ["compact", "Compact (more rows on screen)"]]} />
      </div>
    </Panel>
  );
}

function Choice({ label: text, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: Array<[string, string]> }) {
  return (
    <fieldset className="choice">
      <legend>{text}</legend>
      {options.map(([id, name]) => (
        <label key={id}>
          <input type="radio" name={text} checked={value === id} onChange={() => onChange(id)} />
          {name}
        </label>
      ))}
    </fieldset>
  );
}
