const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
const timeOnly = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });

export function fullTime(iso: string | number | Date): string {
  return dateTime.format(new Date(iso));
}

export function clock(iso: string | number | Date): string {
  return timeOnly.format(new Date(iso));
}

/** "3 minutes ago". Older than a week reads as a date. */
export function ago(iso: string | number | Date): string {
  const then = new Date(iso).getTime();
  const s = Math.round((then - Date.now()) / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return "just now";
  if (abs < 3600) return rtf.format(Math.round(s / 60), "minute");
  if (abs < 86_400) return rtf.format(Math.round(s / 3600), "hour");
  if (abs < 7 * 86_400) return rtf.format(Math.round(s / 86_400), "day");
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(then);
}

export function num(n: number): string {
  return n.toLocaleString();
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${num(n)} ${n === 1 ? one : many}`;
}

/** "false_positive" -> "False positive". */
export function label(text: string): string {
  const s = text.replaceAll("_", " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function shortHash(hash: string): string {
  return hash.length > 14 ? `${hash.slice(0, 12)}…` : hash;
}
