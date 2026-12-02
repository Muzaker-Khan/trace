import { EventEmitter } from "node:events";

/**
 * Tells open consoles that something they may be showing has changed.
 *
 * Only the topic travels ("incidents changed"), never the data. Each console
 * then re-reads what it is showing through the normal, permission-checked
 * calls — so this channel can't leak a row to someone who may not see it.
 */
export type Topic = "events" | "incidents" | "response" | "admin";

const emitter = new EventEmitter();
emitter.setMaxListeners(0);

export function announce(topic: Topic): void {
  emitter.emit("change", topic);
}

export function onChange(listener: (topic: Topic) => void): () => void {
  emitter.on("change", listener);
  return () => emitter.off("change", listener);
}
