// Encryption at rest for provider API keys.
//
// Keys are the one genuinely sensitive thing the AI-provider feature stores: a
// stolen OpenAI/Groq/etc. key is money and data out the door. So they are
// never kept in the clear. Each key is sealed with AES-256-GCM (authenticated,
// so a tampered ciphertext is rejected rather than silently decrypted) under a
// single 32-byte secret, and only the sealed form reaches the database.
//
// The secret comes from TRACE_SECRET_KEY when set (base64 or hex, 32 bytes) —
// that is how a real deployment injects it from a secret store. With nothing
// set, one is generated once into `.secret-key` beside the backend (gitignored,
// like proxy/.control-token), so the feature works out of the box on a single
// host without putting a key in the repo. Rotating the secret makes existing
// sealed keys undecryptable (they are skipped, and the provider shows as
// needing its key re-entered), which is the safe failure, not a crash.

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { log } from "./log.ts";

const KEY_FILE = resolve(import.meta.dirname, "../../.secret-key");
const PREFIX = "v1:"; // sealed-value format tag, so a future scheme can coexist

let cached: { key: Buffer; source: "env" | "file" } | null = null;

function loadKey(): { key: Buffer; source: "env" | "file" } {
  if (cached) return cached;
  const fromEnv = process.env.TRACE_SECRET_KEY?.trim();
  if (fromEnv) {
    const key = decodeKey(fromEnv);
    if (key.length !== 32) throw new Error("TRACE_SECRET_KEY must decode to exactly 32 bytes (base64 or hex)");
    cached = { key, source: "env" };
    return cached;
  }
  // No env key: use the on-disk one, generating it the first time.
  try {
    if (existsSync(KEY_FILE)) {
      const key = decodeKey(readFileSync(KEY_FILE, "utf8").trim());
      if (key.length === 32) {
        cached = { key, source: "file" };
        return cached;
      }
      log.error("secret key file is malformed; generating a new one (existing sealed keys become unreadable)");
    }
    const key = randomBytes(32);
    writeFileSync(KEY_FILE, key.toString("base64"), { encoding: "utf8", mode: 0o600 });
    log.info("generated a local secret key for provider-key encryption", { file: KEY_FILE });
    cached = { key, source: "file" };
    return cached;
  } catch (e) {
    throw new Error(`cannot establish an encryption key (set TRACE_SECRET_KEY): ${e instanceof Error ? e.message : e}`);
  }
}

function decodeKey(raw: string): Buffer {
  // 64 hex chars => a hex key; otherwise treat as base64/base64url.
  if (/^[0-9a-fA-F]{64}$/.test(raw)) return Buffer.from(raw, "hex");
  return Buffer.from(raw, "base64");
}

/** Where the active secret came from, for the status page. Never the key. */
export function keySource(): "env" | "file" {
  return loadKey().source;
}

/** Seal a secret. Output is `v1:<base64(iv|tag|ciphertext)>`, safe to store. */
export function seal(plaintext: string): string {
  const { key } = loadKey();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return PREFIX + Buffer.concat([iv, tag, ct]).toString("base64");
}

/** Open a sealed secret, or null if it can't be read (wrong key, tampered,
 *  unknown format). Callers treat null as "the key is unavailable" rather than
 *  throwing, so one bad row never breaks the whole provider chain. */
export function open(sealed: string | null | undefined): string | null {
  if (!sealed || !sealed.startsWith(PREFIX)) return null;
  try {
    const { key } = loadKey();
    const buf = Buffer.from(sealed.slice(PREFIX.length), "base64");
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const ct = buf.subarray(28);
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

/** Last 4 characters of a secret, for a GUI hint that identifies the key
 *  without revealing it. Short keys collapse to "****". */
export function hint(secret: string): string {
  const tail = secret.trim().slice(-4);
  return secret.trim().length > 8 ? `…${tail}` : "****";
}
