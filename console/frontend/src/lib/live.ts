// The backend's event stream (GET /api/stream, server-sent events). It carries
// only topic names — "incidents changed" — and the data layer (query.ts) then
// re-reads what is on screen through the normal calls.
//
// EventSource reconnects by itself after a dropped connection. While it is
// down, query.ts falls back to a timer, so the console keeps refreshing.

export type Topic = "events" | "incidents" | "response" | "admin";

let source: EventSource | null = null;
let connected = false;
const changeListeners = new Set<(topic: Topic) => void>();
const statusListeners = new Set<() => void>();

function setConnected(value: boolean) {
  if (connected === value) return;
  connected = value;
  for (const l of statusListeners) l();
}

export function startLive() {
  if (source) return;
  source = new EventSource("/api/stream");
  source.onopen = () => setConnected(true);
  source.onerror = () => {
    setConnected(false);
    // A closed stream (signed out, too many tabs) won't retry by itself.
    if (source?.readyState === EventSource.CLOSED) {
      source = null;
      setTimeout(() => {
        if (wanted) startLive();
      }, 15_000);
    }
  };
  source.addEventListener("change", (e) => {
    const topic = (e as MessageEvent<string>).data as Topic;
    for (const l of changeListeners) l(topic);
  });
}
let wanted = false;

export function setLiveWanted(value: boolean) {
  wanted = value;
  if (value) startLive();
  else {
    source?.close();
    source = null;
    setConnected(false);
  }
}

export function liveConnected(): boolean {
  return connected;
}

export function onLiveChange(listener: (topic: Topic) => void): () => void {
  changeListeners.add(listener);
  return () => changeListeners.delete(listener);
}

export function onLiveStatus(listener: () => void): () => void {
  statusListeners.add(listener);
  return () => statusListeners.delete(listener);
}
