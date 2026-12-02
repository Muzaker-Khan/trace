import { useState, type FormEvent } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { Icon } from "../components/Icon";
import { FullPageLoading } from "../components/Shell";
import { Button, Field, Notice } from "../components/ui";
import { authApi, errorText } from "../lib/api";
import { useAuth } from "../lib/auth";

function AuthCard({ title, lead, children }: { title: string; lead: string; children: React.ReactNode }) {
  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="brand brand-lg">
          <span className="brand-mark" aria-hidden="true">
            <Icon name="findings" size={24} />
          </span>
          <span className="brand-name">TRACE</span>
        </div>
        <h1>{title}</h1>
        <p className="hint">{lead}</p>
        {children}
      </div>
    </div>
  );
}

export function LoginPage() {
  const { user, login } = useAuth();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user === undefined) return <FullPageLoading />;
  if (user) {
    // Only ever back to a path inside the console, never to another site.
    const from = (location.state as { from?: string } | null)?.from;
    return <Navigate to={user.mustChangePassword ? "/password" : from && from.startsWith("/") && !from.startsWith("//") ? from : "/overview"} replace />;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email.trim(), password);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Sign in" lead="Tool Risk Analysis, Correlation, and Enforcement for AI agents.">
      <form onSubmit={onSubmit} className="form">
        <Field label="Email">{(id) => <input id={id} type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />}</Field>
        <Field label="Password">{(id) => <input id={id} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />}</Field>
        {error && <Notice tone="bad">{error}</Notice>}
        <Button variant="primary" type="submit" busy={busy}>
          Sign in
        </Button>
      </form>
    </AuthCard>
  );
}

export function ChangePasswordPage() {
  const { user, refresh, logout } = useAuth();
  if (user === undefined) return <FullPageLoading />;
  if (user === null) return <Navigate to="/login" replace />;
  if (!user.mustChangePassword) return <Navigate to="/overview" replace />;

  return (
    <AuthCard title="Choose your password" lead="This account still has the password it was created with. Replace it to continue.">
      <PasswordForm onDone={refresh} />
      <button type="button" className="link" onClick={() => void logout()}>
        Sign out instead
      </button>
    </AuthCard>
  );
}

export function PasswordForm({ onDone }: { onDone: (otherSessionsEnded: number) => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mismatch = again.length > 0 && next !== again;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (next !== again) return;
    setError(null);
    setBusy(true);
    try {
      const r = await authApi.changePassword(current, next);
      setCurrent("");
      setNext("");
      setAgain("");
      onDone(r.otherSessionsEnded);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="form">
      <Field label="Current password">{(id) => <input id={id} type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />}</Field>
      <Field label="New password" hint="At least 12 characters. A few unrelated words work well.">
        {(id) => <input id={id} type="password" autoComplete="new-password" minLength={12} maxLength={72} value={next} onChange={(e) => setNext(e.target.value)} required />}
      </Field>
      <Field label="New password again" error={mismatch ? "The two passwords don't match." : null}>
        {(id) => <input id={id} type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required />}
      </Field>
      {error && <Notice tone="bad">{error}</Notice>}
      <Button variant="primary" type="submit" busy={busy} disabled={mismatch || next.length < 12}>
        Change password
      </Button>
    </form>
  );
}
