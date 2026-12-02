import { badRequest } from "./errors.ts";

/**
 * Keyset paging, newest first.
 *
 * A page ends at a (time, id) pair and the next page asks for rows strictly
 * before it. Unlike OFFSET, a row arriving while someone scrolls can't push
 * an already-seen row onto the next page or make one disappear, and the
 * database walks an index instead of reading and discarding skipped rows.
 * The id breaks ties between rows written in the same millisecond.
 *
 * The cursor is opaque to the client: it is checked here and only ever turned
 * into a typed Date and id, never placed in a query as text.
 */
export interface Position {
  at: Date;
  id: string;
}

export function encodeCursor(p: Position): string {
  return Buffer.from(`${p.at.getTime()}.${p.id}`, "utf8").toString("base64url");
}

export function decodeCursor(cursor: string | undefined): Position | null {
  if (!cursor) return null;
  const text = Buffer.from(cursor, "base64url").toString("utf8");
  const dot = text.indexOf(".");
  const ms = Number(text.slice(0, dot));
  const id = text.slice(dot + 1);
  if (dot < 1 || !Number.isSafeInteger(ms) || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) throw badRequest("cursor is not valid");
  return { at: new Date(ms), id };
}

/** The `where` fragment for "strictly older than this position". */
export function before<F extends string>(field: F, p: Position | null): object {
  if (!p) return {};
  return { OR: [{ [field]: { lt: p.at } }, { [field]: p.at, id: { lt: p.id } }] };
}

/** Rows were fetched with `take: limit + 1`; the extra row only says whether
 *  another page exists. */
export function page<T extends { id: string }>(rows: T[], limit: number, at: (row: T) => Date): { items: T[]; nextCursor: string | null } {
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return { items, nextCursor: rows.length > limit && last ? encodeCursor({ at: at(last), id: last.id }) : null };
}
