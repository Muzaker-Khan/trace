import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

import { errorText } from "../lib/api";
import { useKey } from "../lib/hooks";
import { Icon } from "./Icon";
import { Button } from "./ui";

// --- focus handling shared by the drawer and the dialog --------------------------

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';

/** Moves focus into the overlay when it opens, keeps Tab inside it, and puts
 *  focus back where it was when it closes. */
function useFocusTrap(open: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const before = document.activeElement as HTMLElement | null;
    const el = ref.current;
    el?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || !el) return;
      const items = [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((n) => n.offsetParent !== null);
      if (items.length === 0) return e.preventDefault();
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === el)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      before?.focus?.();
    };
  }, [open]);
  return ref;
}

// --- drawer: detail beside the list it came from ---------------------------------

export function Drawer({ open, title, subtitle, onClose, children, wide }: {
  open: boolean;
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  const ref = useFocusTrap(open);
  useKey("Escape", onClose, open);
  // Stays mounted for the length of the closing animation.
  const [mounted, setMounted] = useState(open);
  useEffect(() => {
    if (open) setMounted(true);
  }, [open]);
  if (!mounted) return null;

  return createPortal(
    <div className={`drawer-layer${open ? " open" : " closing"}`} onAnimationEnd={(e) => !open && e.target === e.currentTarget && setMounted(false)}>
      <div className="scrim" onClick={onClose} />
      <aside className={`drawer${wide ? " wide" : ""}`} role="dialog" aria-modal="true" aria-label={typeof title === "string" ? title : "Details"} tabIndex={-1} ref={ref}>
        <header className="drawer-head">
          <div className="drawer-title">
            <h2>{title}</h2>
            {subtitle && <div className="hint">{subtitle}</div>}
          </div>
          <Button variant="ghost" icon="close" aria-label="Close details" onClick={onClose} />
        </header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>,
    document.body
  );
}

// --- confirmation dialog -----------------------------------------------------------

interface ConfirmOptions {
  title: string;
  body: ReactNode;
  confirmLabel: string;
  danger?: boolean;
}

const ConfirmContext = createContext<(opts: ConfirmOptions) => Promise<boolean>>(async () => false);

// eslint-disable-next-line react/only-export-components
export function useConfirm() {
  return useContext(ConfirmContext);
}

function ConfirmDialog({ opts, onDone }: { opts: ConfirmOptions; onDone: (ok: boolean) => void }) {
  const ref = useFocusTrap(true);
  useKey("Escape", () => onDone(false));
  return createPortal(
    <div className="dialog-layer">
      <div className="scrim" onClick={() => onDone(false)} />
      <div className="dialog" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" tabIndex={-1} ref={ref}>
        <h2 id="confirm-title">{opts.title}</h2>
        <div className="dialog-body">{opts.body}</div>
        <div className="dialog-actions">
          <Button onClick={() => onDone(false)}>Cancel</Button>
          <Button variant={opts.danger ? "danger" : "primary"} onClick={() => onDone(true)}>
            {opts.confirmLabel}
          </Button>
        </div>
      </div>
    </div>,
    document.body
  );
}

// --- toasts -----------------------------------------------------------------------

interface Toast {
  id: number;
  tone: "good" | "bad" | "info";
  text: string;
}

interface ToastApi {
  ok: (text: string) => void;
  error: (e: unknown) => void;
  info: (text: string) => void;
}

const ToastContext = createContext<ToastApi>({ ok: () => {}, error: () => {}, info: () => {} });

// eslint-disable-next-line react/only-export-components
export function useToast() {
  return useContext(ToastContext);
}

export function OverlayProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [confirming, setConfirming] = useState<{ opts: ConfirmOptions; resolve: (ok: boolean) => void } | null>(null);
  const nextId = useRef(1);

  const push = useCallback((tone: Toast["tone"], text: string) => {
    const id = nextId.current++;
    setToasts((t) => [...t.slice(-3), { id, tone, text }]);
    // Errors stay longer: they usually need reading twice.
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "bad" ? 9000 : 4500);
  }, []);

  const toastApi = useMemo<ToastApi>(
    () => ({ ok: (text) => push("good", text), info: (text) => push("info", text), error: (e) => push("bad", errorText(e)) }),
    [push]
  );
  const confirm = useCallback((opts: ConfirmOptions) => new Promise<boolean>((resolve) => setConfirming({ opts, resolve })), []);

  return (
    <ToastContext.Provider value={toastApi}>
      <ConfirmContext.Provider value={confirm}>
        {children}
        {confirming && (
          <ConfirmDialog
            opts={confirming.opts}
            onDone={(ok) => {
              confirming.resolve(ok);
              setConfirming(null);
            }}
          />
        )}
        {createPortal(
          <div className="toasts" role="region" aria-label="Notifications">
            {toasts.map((t) => (
              <div key={t.id} className={`toast toast-${t.tone}`} role={t.tone === "bad" ? "alert" : "status"}>
                <Icon name={t.tone === "good" ? "check" : t.tone === "bad" ? "incident" : "info"} size={16} />
                <span>{t.text}</span>
                <button type="button" aria-label="Dismiss" onClick={() => setToasts((all) => all.filter((x) => x.id !== t.id))}>
                  <Icon name="close" size={13} />
                </button>
              </div>
            ))}
          </div>,
          document.body
        )}
      </ConfirmContext.Provider>
    </ToastContext.Provider>
  );
}
