import { badRequest } from "./errors.ts";

/**
 * Small request validators. Every RPC declares the exact shape it accepts
 * (registry.ts) and the router checks it before the handler runs, so a
 * handler never sees a value of the wrong type, an over-long string or a key
 * it didn't ask for. Written here instead of pulled from a schema library:
 * the dozen shapes this API needs don't justify another dependency in a
 * security tool.
 */
export type Validator<T> = (value: unknown, path: string) => T;

export function str(opts: { min?: number; max?: number; pattern?: RegExp } = {}): Validator<string> {
  const { min = 1, max = 500, pattern } = opts;
  return (value, path) => {
    if (typeof value !== "string") throw badRequest(`${path} must be a string`);
    if (value.length < min || value.length > max) throw badRequest(`${path} must be ${min} to ${max} characters`);
    if (pattern && !pattern.test(value)) throw badRequest(`${path} has characters that aren't allowed`);
    return value;
  };
}

export function int(opts: { min: number; max: number }): Validator<number> {
  return (value, path) => {
    if (typeof value !== "number" || !Number.isInteger(value)) throw badRequest(`${path} must be a whole number`);
    if (value < opts.min || value > opts.max) throw badRequest(`${path} must be from ${opts.min} to ${opts.max}`);
    return value;
  };
}

export function oneOf<const T extends string>(allowed: readonly T[]): Validator<T> {
  return (value, path) => {
    if (typeof value !== "string" || !allowed.includes(value as T)) {
      throw badRequest(`${path} must be one of: ${allowed.join(", ")}`);
    }
    return value as T;
  };
}

export function bool(): Validator<boolean> {
  return (value, path) => {
    if (typeof value !== "boolean") throw badRequest(`${path} must be true or false`);
    return value;
  };
}

export function arr<T>(item: Validator<T>, opts: { min?: number; max: number }): Validator<T[]> {
  return (value, path) => {
    if (!Array.isArray(value)) throw badRequest(`${path} must be a list`);
    if (value.length < (opts.min ?? 0) || value.length > opts.max) {
      throw badRequest(`${path} must have ${opts.min ?? 0} to ${opts.max} items`);
    }
    return value.map((v, i) => item(v, `${path}[${i}]`));
  };
}

export function opt<T>(inner: Validator<T>): Validator<T | undefined> {
  return (value, path) => (value === undefined || value === null ? undefined : inner(value, path));
}

/** An ISO date-time, returned as a Date. */
export function isoDate(): Validator<Date> {
  return (value, path) => {
    if (typeof value !== "string" || value.length > 40) throw badRequest(`${path} must be a date`);
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) throw badRequest(`${path} must be a date`);
    return d;
  };
}

type Shape = Record<string, Validator<unknown>>;
type Infer<S extends Shape> = { [K in keyof S]: ReturnType<S[K]> };

/** An object with exactly these keys. Unknown keys are refused, not ignored:
 *  a caller sending a field the handler doesn't know is either a mistake or a
 *  probe, and both are better surfaced than silently dropped. */
export function obj<S extends Shape>(shape: S): Validator<Infer<S>> {
  const keys = Object.keys(shape);
  return (value, path) => {
    const input = value === undefined || value === null ? {} : value;
    if (typeof input !== "object" || Array.isArray(input)) throw badRequest(`${path} must be an object`);
    const record = input as Record<string, unknown>;
    for (const k of Object.keys(record)) {
      if (!keys.includes(k)) throw badRequest(`${path} has an unknown field '${k.slice(0, 40)}'`);
    }
    const out: Record<string, unknown> = {};
    for (const k of keys) out[k] = shape[k](record[k], `${path}.${k}`);
    return out as Infer<S>;
  };
}

/** A string→string map with bounded size, used for optional request headers.
 *  Keys and values are both length-limited and refuse control characters, so a
 *  configured provider can't smuggle newlines into an outbound request. */
export function record(opts: { maxKeys?: number; keyPattern?: RegExp; maxKeyLen?: number; maxValLen?: number } = {}): Validator<Record<string, string>> {
  const { maxKeys = 12, keyPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/, maxKeyLen = 40, maxValLen = 300 } = opts;
  return (value, path) => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) throw badRequest(`${path} must be an object`);
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > maxKeys) throw badRequest(`${path} may have at most ${maxKeys} entries`);
    const out: Record<string, string> = {};
    for (const [k, val] of entries) {
      if (k.length > maxKeyLen || !keyPattern.test(k)) throw badRequest(`${path} has a disallowed key '${k.slice(0, 40)}'`);
      if (typeof val !== "string" || val.length > maxValLen || /[\u0000-\u001f]/.test(val)) throw badRequest(`${path}.${k} must be a short line of text`);
      out[k] = val;
    }
    return out;
  };
}

export const none = obj({});

// Shapes used by more than one call.
export const id = str({ min: 1, max: 64, pattern: /^[A-Za-z0-9_-]+$/ });
export const email = str({ min: 3, max: 254, pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ });
export const severity = oneOf(["informational", "low", "medium", "high", "critical"]);
export const cursor = str({ min: 1, max: 200, pattern: /^[A-Za-z0-9_-]+$/ });
export const pageSize = int({ min: 1, max: 100 });
/** Free-text search. Bounded, and control characters are refused. */
export const search = str({ min: 1, max: 100, pattern: /^[^\u0000-\u001f]+$/ });
/** bcrypt reads only the first 72 bytes, so a longer password would be
 *  silently truncated; refuse it instead of pretending the rest counts. */
export const password: Validator<string> = (value, path) => {
  const s = str({ min: 12, max: 128 })(value, path);
  if (Buffer.byteLength(s, "utf8") > 72) throw badRequest(`${path} must be at most 72 bytes`);
  return s;
};
