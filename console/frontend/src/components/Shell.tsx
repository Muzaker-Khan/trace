import { Component, Suspense, useEffect, useRef, useState, type ErrorInfo, type ReactNode } from "react";
import { Navigate, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";

import { rpc } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useKey, useLiveConnected } from "../lib/hooks";
import { invalidate, useQuery } from "../lib/query";
import type { Overview } from "../lib/types";
import { Icon, type IconName } from "./Icon";
import { Button, Empty, Skeleton } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  module: string;
  action: string;
}

// The sidebar is the console's only navigation between pages. Tabs appear
// inside a page, for sibling views of that one page — never as a second copy
// of this list.
const NAV: Array<{ group: string; items: NavItem[] }> = [
  {
    group: "Monitor",
    items: [
      { to: "/overview", label: "Overview", icon: "overview", module: "trace", action: "view" },
      { to: "/incidents", label: "Incidents", icon: "incident", module: "trace", action: "view" },
      { to: "/alerts", label: "Alerts", icon: "alert", module: "trace", action: "view" },
    ],
  },
  {
    group: "Analyze",
    items: [
      { to: "/findings", label: "Findings", icon: "findings", module: "trace", action: "view" },
      { to: "/investigate", label: "Investigate", icon: "investigate", module: "trace", action: "view" },
      { to: "/pentest", label: "Active pentest", icon: "response", module: "trace", action: "view" },
      { to: "/engine", label: "Correlation engine", icon: "engine", module: "trace", action: "view" },
    ],
  },
  {
    group: "Respond",
    items: [{ to: "/response", label: "Response", icon: "response", module: "trace", action: "view" }],
  },
  {
    group: "System",
    items: [
      { to: "/settings", label: "Settings", icon: "settings", module: "trace", action: "view" },
      { to: "/admin", label: "Administration", icon: "admin", module: "admin", action: "admin" },
    ],
  },
];

function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme ?? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  return [
    theme,
    () => {
      const next = theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try {
        localStorage.setItem("trace.theme", next); // a display preference, nothing sensitive
      } catch {
        /* storage unavailable */
      }
      setTheme(next);
    },
  ];
}

export function Shell() {
  const { user, can, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const live = useLiveConnected();
  const [theme, toggleTheme] = useTheme();
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem("trace.sidebar") === "collapsed";
    } catch {
      return false;
    }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);

  // The count beside "Incidents" comes from the overview data other pages
  // already load, so it costs no extra request.
  const overview = useQuery<Overview>(user && !user.mustChangePassword ? "overview" : null, (s) => rpc("getOverview", {}, s), { topics: ["events", "incidents", "response"], staleMs: 15_000 });

  useEffect(() => setMobileOpen(false), [location.pathname]);
  // After a page change, focus moves to the page, so a keyboard user starts
  // at its top rather than back in the sidebar.
  useEffect(() => {
    mainRef.current?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }, [location.pathname]);

  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, []);

  if (user === undefined) return <FullPageLoading />;
  if (user === null) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (user.mustChangePassword) return <Navigate to="/password" replace />;

  const groups = NAV.map((g) => ({ ...g, items: g.items.filter((i) => can(i.module, i.action)) })).filter((g) => g.items.length > 0);
  const openIncidents = overview.data?.incidents.open ?? 0;

  function setSidebar(next: boolean) {
    setCollapsed(next);
    try {
      localStorage.setItem("trace.sidebar", next ? "collapsed" : "open");
    } catch {
      /* storage unavailable */
    }
  }

  return (
    <div className={`shell${collapsed ? " collapsed" : ""}${mobileOpen ? " nav-open" : ""}`}>
      <a className="skip" href="#main">
        Skip to content
      </a>

      <aside className="sidebar" aria-label="Main">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <Icon name="findings" size={20} />
          </span>
          <span className="brand-name">TRACE</span>
        </div>

        <nav className="nav">
          {groups.map((g) => (
            <div key={g.group} className="nav-group">
              <div className="nav-label">{g.group}</div>
              {g.items.map((item) => (
                <NavLink key={item.to} to={item.to} className={({ isActive }) => `nav-link${isActive ? " active" : ""}`} title={collapsed ? item.label : undefined}>
                  <Icon name={item.icon} size={18} />
                  <span className="nav-text">{item.label}</span>
                  {item.to === "/incidents" && openIncidents > 0 && (
                    <span className="nav-count" aria-label={`${openIncidents} open`}>
                      {openIncidents > 99 ? "99+" : openIncidents}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <button type="button" className="nav-collapse" onClick={() => setSidebar(!collapsed)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
          <Icon name={collapsed ? "chevronRight" : "chevronLeft"} size={16} />
          <span className="nav-text">Collapse</span>
        </button>
      </aside>
      <div className="nav-scrim" onClick={() => setMobileOpen(false)} />

      <div className="main-col">
        <header className="topbar">
          <Button variant="ghost" icon="menu" className="only-narrow" aria-label="Open navigation" onClick={() => setMobileOpen(true)} />
          <button type="button" className="palette-open" onClick={() => setPaletteOpen(true)}>
            <Icon name="search" size={15} />
            <span>Go to…</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="topbar-spacer" />
          <span className={`live ${live ? "on" : "off"}`} title={live ? "Changes appear as they happen" : "Live updates are reconnecting; data refreshes every 15 seconds meanwhile"}>
            <i aria-hidden="true" />
            {live ? "Live" : "Reconnecting"}
          </span>
          <Button variant="ghost" icon="refresh" aria-label="Refresh this page's data" title="Refresh" onClick={() => invalidate(() => true)} />
          <Button variant="ghost" icon={theme === "dark" ? "sun" : "moon"} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`} title="Theme" onClick={toggleTheme} />
          <UserMenu name={user.name} email={user.email} role={user.role} onAccount={() => navigate("/settings?tab=account")} onLogout={() => void logout()} />
        </header>

        <main id="main" className="content" tabIndex={-1} ref={mainRef}>
          <ErrorBoundary key={location.pathname}>
            <Suspense fallback={<PageLoading />}>
              {/* Keyed by path so each page plays its entrance once. */}
              <div className="page" key={location.pathname}>
                <Outlet />
              </div>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>

      {paletteOpen && <Palette items={groups.flatMap((g) => g.items)} onClose={() => setPaletteOpen(false)} />}
    </div>
  );
}

function UserMenu({ name, email, role, onAccount, onLogout }: { name: string; email: string; role: string; onAccount: () => void; onLogout: () => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useKey("Escape", () => setOpen(false), open);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);

  return (
    <div className="usermenu" ref={ref}>
      <button type="button" className="usermenu-btn" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="avatar" aria-hidden="true">
          {name.slice(0, 1).toUpperCase()}
        </span>
        <span className="usermenu-name">{name}</span>
        <Icon name="chevronDown" size={14} />
      </button>
      {open && (
        <div className="menu" role="menu">
          <div className="menu-who">
            <strong>{email}</strong>
            <span>{role.replaceAll("_", " ")}</span>
          </div>
          <button type="button" role="menuitem" onClick={() => (setOpen(false), onAccount())}>
            <Icon name="user" size={15} /> Account and password
          </button>
          <button type="button" role="menuitem" onClick={onLogout}>
            <Icon name="logout" size={15} /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}

/** Ctrl+K: jump to a page by typing part of its name. */
function Palette({ items, onClose }: { items: NavItem[]; onClose: () => void }) {
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [index, setIndex] = useState(0);
  const matches = items.filter((i) => i.label.toLowerCase().includes(text.trim().toLowerCase()));
  useKey("Escape", onClose);

  function go(item: NavItem | undefined) {
    if (!item) return;
    onClose();
    navigate(item.to);
  }

  return (
    <div className="dialog-layer">
      <div className="scrim" onClick={onClose} />
      <div className="palette" role="dialog" aria-modal="true" aria-label="Go to a page">
        <div className="search">
          <Icon name="search" size={16} />
          <input
            autoFocus
            value={text}
            placeholder="Go to a page…"
            aria-label="Go to a page"
            onChange={(e) => (setText(e.target.value), setIndex(0))}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setIndex((i) => Math.min(matches.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIndex((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter") go(matches[index]);
            }}
          />
        </div>
        <ul role="listbox">
          {matches.map((m, i) => (
            <li key={m.to} role="option" aria-selected={i === index} className={i === index ? "on" : ""} onMouseEnter={() => setIndex(i)} onClick={() => go(m)}>
              <Icon name={m.icon} size={16} />
              {m.label}
            </li>
          ))}
          {matches.length === 0 && <li className="none">No page matches.</li>}
        </ul>
      </div>
    </div>
  );
}

export function PageLoading() {
  return (
    <div className="page-loading">
      <Skeleton rows={1} height={34} />
      <Skeleton rows={7} />
    </div>
  );
}

export function FullPageLoading() {
  return (
    <div className="full-center" aria-busy="true">
      <span className="spinner spinner-lg" aria-label="Loading" />
    </div>
  );
}

/** A page that throws shows this instead of a blank console; the sidebar
 *  stays usable, and moving to another page clears it. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("page error", error, info.componentStack);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="page">
        <Empty title="This page hit a problem" icon="incident">
          {this.state.error.message || "Something went wrong while drawing this page."}
        </Empty>
        <div className="center">
          <Button icon="refresh" onClick={() => this.setState({ error: null })}>
            Try again
          </Button>
        </div>
      </div>
    );
  }
}

export function RequirePermission({ module, action, children }: { module: string; action: string; children: ReactNode }) {
  const { can } = useAuth();
  // Convenience only: the backend refuses the calls regardless of what is drawn.
  if (!can(module, action)) {
    return (
      <Empty title="You don't have access to this page" icon="lock">
        It needs the {module}:{action} permission. Ask an administrator if you think you should have it.
      </Empty>
    );
  }
  return <>{children}</>;
}
