// A small data layer: one cache shared by every page, so going back to a page
// shows what was already loaded while it refreshes, and two panels asking for
// the same thing share one request.
//
// Data refreshes three ways:
//  - the backend's event stream says a topic changed (live.ts) — the normal path;
//  - a timer, for data the stream doesn't cover or while the stream is down;
//  - the tab becoming visible again. Hidden tabs fetch nothing.
//
// Written here (about 250 lines) instead of taken from a library: the console
// needs exactly these behaviours and the project keeps its dependencies few.

import { useCallback, useEffect, useRef, useSyncExternalStore } from "react";

import { liveConnected, onLiveChange, type Topic } from "./live";
import type { Page } from "./types";

interface Entry<T> {
  data?: T;
  error?: unknown;
  at: number;
  promise?: Promise<void>;
  version: number;
  listeners: Set<() => void>;
  topics: Topic[];
  refetch?: () => void;
}

const cache = new Map<string, Entry<unknown>>();

function entryFor<T>(key: string): Entry<T> {
  let e = cache.get(key) as Entry<T> | undefined;
  if (!e) {
    e = { at: 0, version: 0, listeners: new Set(), topics: [] };
    cache.set(key, e as Entry<unknown>);
  }
  return e;
}

function notify(e: Entry<unknown>) {
  e.version += 1;
  for (const l of e.listeners) l();
}

/** Forget everything — on sign-out, so the next user starts clean. */
export function clearCache() {
  cache.clear();
}

/** Mark matching entries stale and refresh the ones on screen. */
export function invalidate(match: (key: string) => boolean) {
  for (const [key, e] of cache) {
    if (!match(key)) continue;
    e.at = 0;
    if (e.listeners.size > 0) e.refetch?.();
  }
}

onLiveChange((topic) => {
  for (const e of cache.values()) {
    if (!e.topics.includes(topic)) continue;
    e.at = 0;
    if (e.listeners.size > 0 && document.visibilityState === "visible") e.refetch?.();
  }
});

export interface QueryOptions {
  /** How long loaded data counts as fresh. */
  staleMs?: number;
  /** Refresh on a timer while visible (for data with no live topic). */
  refetchMs?: number;
  /** Refresh when the backend announces a change to any of these. */
  topics?: Topic[];
}

export interface QueryResult<T> {
  data: T | undefined;
  error: unknown;
  /** No data yet. */
  loading: boolean;
  /** Has data and is fetching newer data. */
  refreshing: boolean;
  refetch: () => void;
}

// While the event stream is down, topic-driven data falls back to this timer.
const FALLBACK_MS = 15_000;

export function useQuery<T>(key: string | null, fn: (signal: AbortSignal) => Promise<T>, opts: QueryOptions = {}): QueryResult<T> {
  const { staleMs = 10_000, refetchMs, topics } = opts;
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const entry = key ? entryFor<T>(key) : null;

  const run = useCallback(() => {
    if (!entry || entry.promise) return;
    const controller = new AbortController();
    entry.promise = fnRef.current(controller.signal)
      .then(
        (data) => {
          entry.data = data;
          entry.error = undefined;
          entry.at = Date.now();
        },
        (error) => {
          entry.error = error;
          entry.at = Date.now();
        }
      )
      .finally(() => {
        entry.promise = undefined;
        notify(entry as Entry<unknown>);
      });
    notify(entry as Entry<unknown>);
  }, [entry]);

  const subscribe = useCallback(
    (listener: () => void) => {
      if (!entry) return () => {};
      entry.listeners.add(listener);
      return () => entry.listeners.delete(listener);
    },
    [entry]
  );
  useSyncExternalStore(subscribe, () => entry?.version ?? 0);

  useEffect(() => {
    if (!entry) return;
    entry.topics = topics ?? [];
    entry.refetch = run;
    if (Date.now() - entry.at > staleMs) run();

    const tick = () => {
      if (document.visibilityState !== "visible") return;
      const every = refetchMs ?? (topics?.length && !liveConnected() ? FALLBACK_MS : undefined);
      if (every && Date.now() - entry.at >= every) run();
    };
    const timer = setInterval(tick, 1000);
    const onVisible = () => {
      if (document.visibilityState === "visible" && Date.now() - entry.at > staleMs) run();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
    // `topics` is a fresh array each render; its contents are what matter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entry, run, staleMs, refetchMs, topics?.join(",")]);

  return {
    data: entry?.data,
    error: entry?.data === undefined ? entry?.error : undefined,
    loading: Boolean(entry) && entry!.data === undefined && entry!.error === undefined,
    refreshing: Boolean(entry?.promise) && entry?.data !== undefined,
    refetch: run,
  };
}

// --- lists that load more as you scroll ---------------------------------------

interface ListState<T> {
  items: T[];
  nextCursor: string | null;
  total: number | null;
  /** Rows that arrived at the top while the reader was further down. */
  pending: T[];
  loadingMore: boolean;
  extra: unknown;
}

export interface InfiniteResult<T, X> {
  items: T[];
  total: number | null;
  hasMore: boolean;
  loading: boolean;
  loadingMore: boolean;
  refreshing: boolean;
  error: unknown;
  /** New rows waiting to be shown at the top. */
  pendingCount: number;
  showPending: () => void;
  loadMore: () => void;
  refresh: () => void;
  /** Whatever else the first page carried (counts by status, and so on). */
  extra: X | undefined;
}

/**
 * A list read newest-first, one page at a time.
 *
 * `fetchPage(cursor)` returns a page and the cursor for the next one. When
 * the first page is re-read (a live change, a timer), rows already shown are
 * updated in place and rows that weren't there before are held as "pending":
 * if the reader is at the top they are added at once, otherwise a "N new"
 * button appears, so the list never jumps under someone reading it.
 */
export function useInfinite<T extends { id: string }, X = unknown>(
  key: string,
  fetchPage: (cursor: string | undefined, signal: AbortSignal) => Promise<Page<T>>,
  opts: QueryOptions = {}
): InfiniteResult<T, X> {
  const fetchRef = useRef(fetchPage);
  fetchRef.current = fetchPage;
  const listKey = `list:${key}`;

  const first = useQuery<ListState<T>>(
    listKey,
    async (signal) => {
      const page = await fetchRef.current(undefined, signal);
      const { items, nextCursor, total, ...extra } = page as Page<T> & Record<string, unknown>;
      const prev = (cache.get(listKey) as Entry<ListState<T>> | undefined)?.data;
      if (!prev) return { items, nextCursor, total, pending: [], loadingMore: false, extra };

      // Merge: refresh rows we already show, collect rows we don't.
      const fresh = new Map(items.map((i) => [i.id, i]));
      const shown = new Set(prev.items.map((i) => i.id));
      const merged = prev.items.map((i) => fresh.get(i.id) ?? i);
      const arrived = items.filter((i) => !shown.has(i.id));
      const atTop = window.scrollY < 120;
      // If the whole first page is new there is a gap between it and what is
      // shown; start again from the top instead of showing a list with a hole.
      if (arrived.length === items.length && items.length > 0 && prev.items.length > 0) {
        return { items, nextCursor, total, pending: [], loadingMore: false, extra };
      }
      return {
        items: atTop ? [...arrived, ...merged] : merged,
        nextCursor: prev.nextCursor,
        total: total ?? prev.total,
        pending: atTop ? [] : arrived,
        loadingMore: prev.loadingMore,
        extra,
      };
    },
    opts
  );

  const mutate = useCallback(
    (change: (s: ListState<T>) => ListState<T>) => {
      const e = cache.get(listKey) as Entry<ListState<T>> | undefined;
      if (!e?.data) return;
      e.data = change(e.data);
      notify(e as Entry<unknown>);
    },
    [listKey]
  );

  const loadMore = useCallback(() => {
    const e = cache.get(listKey) as Entry<ListState<T>> | undefined;
    const s = e?.data;
    if (!s || !s.nextCursor || s.loadingMore) return;
    mutate((x) => ({ ...x, loadingMore: true }));
    fetchRef
      .current(s.nextCursor, new AbortController().signal)
      .then((page) => {
        mutate((x) => {
          const have = new Set(x.items.map((i) => i.id));
          return { ...x, items: [...x.items, ...page.items.filter((i) => !have.has(i.id))], nextCursor: page.nextCursor, loadingMore: false };
        });
      })
      .catch(() => mutate((x) => ({ ...x, loadingMore: false })));
  }, [listKey, mutate]);

  const showPending = useCallback(() => {
    mutate((x) => ({ ...x, items: [...x.pending, ...x.items], pending: [] }));
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, [mutate]);

  const s = first.data;
  return {
    items: s?.items ?? [],
    total: s?.total ?? null,
    hasMore: Boolean(s?.nextCursor),
    loading: first.loading,
    loadingMore: s?.loadingMore ?? false,
    refreshing: first.refreshing,
    error: first.error,
    pendingCount: s?.pending.length ?? 0,
    showPending,
    loadMore,
    refresh: first.refetch,
    extra: s?.extra as X | undefined,
  };
}
