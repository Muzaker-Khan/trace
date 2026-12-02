import { useState, type FormEvent } from "react";

import { DataTable, type Column } from "../components/DataTable";
import { ChipFilter, FilterBar, SearchBox } from "../components/FilterBar";
import { JsonView } from "../components/JsonView";
import { Drawer, useConfirm, useToast } from "../components/overlays";
import { Badge, Button, Empty, Facts, Field, Notice, PageHeader, Panel, TabPanel, Tabs, type Tone } from "../components/ui";
import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, fullTime, label } from "../lib/format";
import { useNow, useUrlState } from "../lib/hooks";
import { invalidate, useInfinite, useQuery } from "../lib/query";
import type { AdminRole, AdminSession, AdminUser, AuditRow, Page } from "../lib/types";

type Tab = "users" | "roles" | "sessions" | "audit";
const OUTCOME_TONE: Record<string, Tone> = { success: "good", denied: "bad", error: "warn" };

export default function AdminPage() {
  const url = useUrlState();
  useNow();
  const tab: Tab = (["users", "roles", "sessions", "audit"] as const).find((t) => t === url.get("tab")) ?? "users";

  return (
    <>
      <PageHeader title="Administration" subtitle="Who can use TRACE, what they can do, where they are signed in, and what they did." />
      <Tabs<Tab>
        label="Administration"
        active={tab}
        onChange={(id) => url.set({ tab: id === "users" ? null : id, q: null, outcome: null })}
        tabs={[
          { id: "users", label: "Users" },
          { id: "roles", label: "Roles" },
          { id: "sessions", label: "Sessions" },
          { id: "audit", label: "Audit trail" },
        ]}
      />
      <TabPanel id={tab}>
        {tab === "users" && <Users />}
        {tab === "roles" && <Roles />}
        {tab === "sessions" && <Sessions />}
        {tab === "audit" && <Audit />}
      </TabPanel>
    </>
  );
}

const refreshAdmin = () => invalidate((k) => k.startsWith("admin:") || k.startsWith("list:audit"));

function Users() {
  const { user: me } = useAuth();
  const toast = useToast();
  const confirm = useConfirm();
  const users = useQuery<{ users: AdminUser[] }>("admin:users", (s) => rpc("listUsers", {}, s), { topics: ["admin"] });
  const roles = useQuery<{ roles: AdminRole[] }>("admin:roles", (s) => rpc("listRoles", {}, s), { staleMs: 60_000 });
  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<AdminUser | null>(null);

  async function run(done: string, fn: () => Promise<unknown>) {
    try {
      await fn();
      toast.ok(done);
      refreshAdmin();
    } catch (e) {
      toast.error(e);
    }
  }

  async function changeRole(u: AdminUser, roleId: string) {
    const role = roles.data?.roles.find((r) => r.id === roleId);
    if (!role || role.id === u.roleId) return;
    if (!(await confirm({ title: `Make ${u.email} ${label(role.name).toLowerCase()}?`, body: <p>Their permissions become: {role.permissions.join(", ")}. They are signed out everywhere so the change applies from a clean sign-in.</p>, confirmLabel: "Change role" }))) return;
    await run(`${u.email} is now ${label(role.name).toLowerCase()}.`, () => rpc("updateUserRole", { userId: u.id, roleId }));
  }

  async function setDisabled(u: AdminUser, disabled: boolean) {
    if (disabled && !(await confirm({ title: `Disable ${u.email}?`, body: <p>They are signed out at once and can't sign in again until the account is enabled. Their notes and audit history are kept.</p>, confirmLabel: "Disable account", danger: true }))) return;
    await run(disabled ? `${u.email} is disabled.` : `${u.email} is enabled.`, () => rpc("setUserDisabled", { userId: u.id, disabled }));
  }

  const columns: Array<Column<AdminUser>> = [
    { key: "who", header: "User", width: "minmax(220px, 2fr)", render: (u) => <span className="who"><strong>{u.name}</strong><span className="hint">{u.email}{u.id === me?.id ? " (you)" : ""}</span></span> },
    {
      key: "role",
      header: "Role",
      width: "170px",
      render: (u) => (
        <select aria-label={`Role of ${u.email}`} value={u.roleId} onChange={(e) => void changeRole(u, e.target.value)} onClick={(e) => e.stopPropagation()}>
          {(roles.data?.roles ?? []).map((r) => (
            <option key={r.id} value={r.id}>
              {label(r.name)}
            </option>
          ))}
        </select>
      ),
    },
    { key: "state", header: "State", width: "210px", render: (u) => <span className="tags">{u.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="good">active</Badge>}{u.mustChangePassword && <Badge tone="warn">must change password</Badge>}</span> },
    { key: "sessions", header: "Sessions", width: "90px", align: "right", render: (u) => u.activeSessions },
    { key: "created", header: "Created", width: "120px", align: "right", render: (u) => <time title={fullTime(u.createdAt)}>{ago(u.createdAt)}</time> },
    {
      key: "act",
      header: "",
      width: "230px",
      align: "right",
      render: (u) => (
        <span className="row end">
          <Button small onClick={() => setResetting(u)}>
            Reset password
          </Button>
          {u.id !== me?.id && (
            <Button small variant={u.disabled ? "default" : "danger"} onClick={() => void setDisabled(u, !u.disabled)}>
              {u.disabled ? "Enable" : "Disable"}
            </Button>
          )}
        </span>
      ),
    },
  ];

  return (
    <>
      <div className="row end above-table">
        <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>
          Add user
        </Button>
      </div>
      <DataTable label="Users" columns={columns} rows={users.data?.users ?? []} rowKey={(u) => u.id} loading={users.loading} error={users.error} onRetry={users.refetch} />

      <Drawer open={creating} onClose={() => setCreating(false)} title="Add user">
        <UserForm roles={roles.data?.roles ?? []} onDone={() => (setCreating(false), refreshAdmin())} />
      </Drawer>
      <Drawer open={Boolean(resetting)} onClose={() => setResetting(null)} title="Reset password" subtitle={resetting?.email}>
        {resetting && <ResetForm user={resetting} onDone={() => (setResetting(null), refreshAdmin())} />}
      </Drawer>
    </>
  );
}

function UserForm({ roles, onDone }: { roles: AdminRole[]; onDone: () => void }) {
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [roleId, setRoleId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const role = roles.find((r) => r.id === (roleId || roles.find((x) => x.name === "l1_analyst")?.id));

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!role) return;
    setBusy(true);
    setError(null);
    try {
      await rpc("createUser", { email: email.trim(), name: name.trim(), password, roleId: role.id });
      toast.ok(`${email.trim()} was added.`);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <Field label="Name">{(id) => <input id={id} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} required autoFocus />}</Field>
      <Field label="Email">{(id) => <input id={id} type="email" value={email} maxLength={254} onChange={(e) => setEmail(e.target.value)} required />}</Field>
      <Field label="Role" hint={role ? `Can: ${role.permissions.join(", ")}` : undefined}>
        {(id) => (
          <select id={id} value={role?.id ?? ""} onChange={(e) => setRoleId(e.target.value)}>
            {roles.map((r) => (
              <option key={r.id} value={r.id}>
                {label(r.name)}
              </option>
            ))}
          </select>
        )}
      </Field>
      <Field label="First password" hint="At least 12 characters. They must replace it at first sign-in, so you never know the one they use.">
        {(id) => <input id={id} type="password" autoComplete="new-password" minLength={12} maxLength={72} value={password} onChange={(e) => setPassword(e.target.value)} required />}
      </Field>
      {error && <Notice tone="bad">{error}</Notice>}
      <Button variant="primary" type="submit" busy={busy} disabled={password.length < 12 || !email || !name}>
        Add user
      </Button>
    </form>
  );
}

function ResetForm({ user, onDone }: { user: AdminUser; onDone: () => void }) {
  const toast = useToast();
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await rpc("resetUserPassword", { userId: user.id, password });
      toast.ok(`Password reset for ${user.email}. They are signed out everywhere.`);
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <p className="hint">Sets a temporary password, signs {user.email} out everywhere, and makes them choose their own at the next sign-in.</p>
      <Field label="Temporary password" hint="At least 12 characters.">
        {(id) => <input id={id} type="password" autoComplete="new-password" minLength={12} maxLength={72} value={password} onChange={(e) => setPassword(e.target.value)} required autoFocus />}
      </Field>
      {error && <Notice tone="bad">{error}</Notice>}
      <Button variant="primary" type="submit" busy={busy} disabled={password.length < 12}>
        Reset password
      </Button>
    </form>
  );
}

function Roles() {
  const roles = useQuery<{ roles: AdminRole[] }>("admin:roles", (s) => rpc("listRoles", {}, s), { staleMs: 60_000 });
  const columns: Array<Column<AdminRole>> = [
    { key: "name", header: "Role", width: "minmax(160px, 1fr)", render: (r) => <strong>{label(r.name)}</strong> },
    { key: "perms", header: "Permissions", width: "minmax(260px, 3fr)", render: (r) => <span className="tags">{r.permissions.map((p) => <Badge key={p}>{p}</Badge>)}</span> },
    { key: "users", header: "Users", width: "90px", align: "right", render: (r) => r.users },
    { key: "kind", header: "", width: "110px", align: "right", render: (r) => (r.isBuiltIn ? <Badge>built in</Badge> : null) },
  ];
  return (
    <>
      <Panel title="What each permission allows">
        <Facts
          items={[
            { label: "trace:view", value: "Read everything in the console." },
            { label: "trace:edit", value: "Run engine benchmarks." },
            { label: "trace:escalate", value: "Triage incidents, run scenarios, quarantine tools and block at the gate." },
            { label: "trace:admin", value: "All of the above, plus releasing a quarantine, lifting a block and crashing an engine worker." },
            { label: "admin:admin", value: "This administration page: users, roles, sessions and the audit trail." },
          ]}
        />
      </Panel>
      <DataTable label="Roles" columns={columns} rows={roles.data?.roles ?? []} rowKey={(r) => r.id} loading={roles.loading} error={roles.error} onRetry={roles.refetch} />
    </>
  );
}

function Sessions() {
  const toast = useToast();
  const confirm = useConfirm();
  const sessions = useQuery<{ sessions: AdminSession[] }>("admin:sessions", (s) => rpc("listSessions", {}, s), { topics: ["admin"], staleMs: 5000 });

  async function revoke(s: AdminSession) {
    if (!(await confirm({ title: "End this session?", body: <p>{s.userEmail} is signed out of that browser at their next click.</p>, confirmLabel: "End session", danger: true }))) return;
    try {
      await rpc("revokeSession", { sessionId: s.id });
      toast.ok("Session ended.");
      refreshAdmin();
    } catch (e) {
      toast.error(e);
    }
  }

  const columns: Array<Column<AdminSession>> = [
    { key: "who", header: "User", width: "minmax(200px, 1.6fr)", render: (s) => <span className="row">{s.userEmail}{s.current && <Badge tone="info">this session</Badge>}</span> },
    { key: "ip", header: "Address", width: "150px", render: (s) => <code>{s.ip ?? "—"}</code> },
    { key: "ua", header: "Browser", width: "minmax(200px, 2fr)", render: (s) => <span className="muted">{s.userAgent ?? "—"}</span> },
    { key: "start", header: "Signed in", width: "128px", align: "right", render: (s) => <time title={fullTime(s.createdAt)}>{ago(s.createdAt)}</time> },
    { key: "seen", header: "Last active", width: "128px", align: "right", render: (s) => <time title={fullTime(s.lastSeenAt)}>{ago(s.lastSeenAt)}</time> },
    { key: "act", header: "", width: "100px", align: "right", render: (s) => (s.current ? null : <Button small variant="danger" onClick={() => void revoke(s)}>End</Button>) },
  ];
  return (
    <>
      <p className="hint above-table">Every browser currently signed in. Ending a session takes effect on that browser's next request.</p>
      <DataTable label="Sessions" columns={columns} rows={sessions.data?.sessions ?? []} rowKey={(s) => s.id} loading={sessions.loading} error={sessions.error} onRetry={sessions.refetch} />
    </>
  );
}

function Audit() {
  const url = useUrlState();
  const q = url.get("q");
  const outcomes = url.list("outcome");
  const [open, setOpen] = useState<AuditRow | null>(null);
  const list = useInfinite<AuditRow>(
    `audit:${q}:${outcomes.join()}`,
    (cursor, signal) => rpc<Page<AuditRow>>("listAudit", { limit: 50, ...(cursor ? { cursor } : {}), ...(q ? { q } : {}), ...(outcomes.length ? { outcomes } : {}) }, signal),
    { topics: ["admin"] }
  );

  const columns: Array<Column<AuditRow>> = [
    { key: "at", header: "When", width: "128px", render: (r) => <time title={fullTime(r.at)}>{ago(r.at)}</time> },
    { key: "outcome", header: "Outcome", width: "104px", render: (r) => <Badge tone={OUTCOME_TONE[r.outcome] ?? "neutral"}>{r.outcome}</Badge> },
    { key: "action", header: "Action", width: "minmax(200px, 2fr)", render: (r) => <code>{r.action}</code> },
    { key: "user", header: "User", width: "minmax(180px, 1.5fr)", render: (r) => r.userEmail ?? "—" },
    { key: "target", header: "Target", width: "minmax(140px, 1.2fr)", render: (r) => r.targetId ?? "—" },
    { key: "ip", header: "Address", width: "140px", render: (r) => <code>{r.sourceIp ?? "—"}</code> },
  ];
  const filtered = Boolean(q || outcomes.length);

  return (
    <>
      <p className="hint above-table">What people did to TRACE itself: sign-ins, every call that changes something, every refused permission. Detections are in Alerts.</p>
      <FilterBar active={filtered} onClear={() => url.set({ q: null, outcome: null })}>
        <SearchBox value={q} onChange={(v) => url.set({ q: v || null })} placeholder="Search action, user, target or address" />
        <ChipFilter label="Outcome" options={["success", "denied", "error"]} selected={outcomes} onChange={(v) => url.set({ outcome: v })} />
      </FilterBar>
      <DataTable
        label="Audit trail"
        noun="entry"
        columns={columns}
        rows={list.items}
        rowKey={(r) => r.id}
        onOpen={setOpen}
        selectedKey={open?.id}
        loading={list.loading}
        error={list.error}
        onRetry={list.refresh}
        total={list.total}
        hasMore={list.hasMore}
        loadingMore={list.loadingMore}
        onLoadMore={list.loadMore}
        pendingCount={list.pendingCount}
        onShowPending={list.showPending}
        empty={<Empty title={filtered ? "Nothing matches these filters" : "No audit entries yet"} />}
      />
      <Drawer open={Boolean(open)} onClose={() => setOpen(null)} title={open?.action ?? "Audit entry"} subtitle={open && <Badge tone={OUTCOME_TONE[open.outcome] ?? "neutral"}>{open.outcome}</Badge>}>
        {open && (
          <div className="stack">
            <Facts
              items={[
                { label: "When", value: fullTime(open.at) },
                { label: "User", value: open.userEmail },
                { label: "Target", value: open.targetId ? `${open.targetType ?? ""} ${open.targetId}`.trim() : null },
                { label: "Address", value: open.sourceIp ? <code>{open.sourceIp}</code> : null },
                { label: "Entry ID", value: <code>{open.id}</code> },
              ]}
            />
            <JsonView title="Detail" value={open.detail} />
          </div>
        )}
      </Drawer>
    </>
  );
}
