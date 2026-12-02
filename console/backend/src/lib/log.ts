/**
 * One JSON object per line on stdout, so whatever collects the logs can parse
 * them without a pattern. Request bodies, cookies and tokens are never passed
 * in: callers log what happened (method, path, status, who), not what was sent.
 */
type Level = "info" | "warn" | "error";

function write(level: Level, msg: string, fields: Record<string, unknown> = {}): void {
  const line: Record<string, unknown> = { t: new Date().toISOString(), level, msg, ...fields };
  if (fields.err instanceof Error) {
    line.err = { name: fields.err.name, message: fields.err.message, stack: fields.err.stack };
  }
  const out = JSON.stringify(line);
  if (level === "error") console.error(out);
  else console.log(out);
}

export const log = {
  info: (msg: string, fields?: Record<string, unknown>) => write("info", msg, fields),
  warn: (msg: string, fields?: Record<string, unknown>) => write("warn", msg, fields),
  error: (msg: string, fields?: Record<string, unknown>) => write("error", msg, fields),
};
