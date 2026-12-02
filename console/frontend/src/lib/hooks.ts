import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { useSearchParams } from "react-router-dom";

import { liveConnected, onLiveStatus } from "./live";

/**
 * Filter state kept in the address bar, so a filtered view can be bookmarked,
 * shared, and survives a reload or the back button.
 */
export function useUrlState(): {
  get: (key: string) => string;
  list: (key: string) => string[];
  set: (changes: Record<string, string | string[] | null>) => void;
} {
  const [params, setParams] = useSearchParams();
  const get = useCallback((key: string) => params.get(key) ?? "", [params]);
  const list = useCallback((key: string) => (params.get(key) ?? "").split(",").filter(Boolean), [params]);
  const set = useCallback(
    (changes: Record<string, string | string[] | null>) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            const text = Array.isArray(v) ? v.join(",") : v;
            if (text) next.set(k, text);
            else next.delete(k);
          }
          return next;
        },
        { replace: true }
      );
    },
    [setParams]
  );
  return { get, list, set };
}

/** The value, but only after it has stopped changing for `ms`. */
export function useDebounced<T>(value: T, ms = 250): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return settled;
}

/** Calls `onVisible` whenever the returned element scrolls near the viewport. */
export function useNearViewport(onVisible: () => void, enabled: boolean) {
  const ref = useRef<HTMLDivElement | null>(null);
  const cb = useRef(onVisible);
  cb.current = onVisible;
  useEffect(() => {
    const el = ref.current;
    if (!el || !enabled) return;
    const io = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && cb.current(), { rootMargin: "600px 0px" });
    io.observe(el);
    return () => io.disconnect();
  }, [enabled]);
  return ref;
}

export function useLiveConnected(): boolean {
  return useSyncExternalStore(onLiveStatus, liveConnected);
}

/** Re-renders on a slow clock so "3 minutes ago" stays true. */
export function useNow(everyMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), everyMs);
    return () => clearInterval(t);
  }, [everyMs]);
  return now;
}

export function useKey(key: string, handler: (e: KeyboardEvent) => void, enabled = true) {
  const h = useRef(handler);
  h.current = handler;
  useEffect(() => {
    if (!enabled) return;
    const on = (e: KeyboardEvent) => {
      if (e.key === key) h.current(e);
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, [key, enabled]);
}
