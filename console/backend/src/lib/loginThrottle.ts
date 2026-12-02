/**
 * Login brute-force throttle.
 *
 * Keyed on IP + email together rather than either alone: keying only on
 * email lets one attacker lock out a real analyst (a denial-of-service
 * against the SOC's own responders), and keying only on IP lets a single
 * source spray many accounts. The pair bounds both.
 *
 * Counted in memory, so it covers one backend process and starts clean on a
 * restart. That is what TRACE runs as today. A deployment with several
 * backends behind a load balancer would need these counters in Redis, since a
 * per-process counter is bypassed by spreading attempts across the nodes.
 */

const WINDOW_MS = 15 * 60 * 1000; // failures older than this stop counting
const MAX_FAILURES = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

interface Attempt {
  failures: number[]; // timestamps
  lockedUntil: number | null;
}

const attempts = new Map<string, Attempt>();

function key(ip: string | null, email: string): string {
  return `${ip ?? "unknown"}|${email.toLowerCase()}`;
}

function prune(a: Attempt, now: number): void {
  a.failures = a.failures.filter((t) => now - t < WINDOW_MS);
}

export interface ThrottleState {
  blocked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
}

export function checkThrottle(ip: string | null, email: string): ThrottleState {
  const now = Date.now();
  const a = attempts.get(key(ip, email));
  if (!a) return { blocked: false, retryAfterSeconds: 0, remainingAttempts: MAX_FAILURES };

  if (a.lockedUntil && a.lockedUntil > now) {
    return {
      blocked: true,
      retryAfterSeconds: Math.ceil((a.lockedUntil - now) / 1000),
      remainingAttempts: 0,
    };
  }
  if (a.lockedUntil && a.lockedUntil <= now) {
    attempts.delete(key(ip, email)); // lockout expired: start clean
    return { blocked: false, retryAfterSeconds: 0, remainingAttempts: MAX_FAILURES };
  }

  prune(a, now);
  return {
    blocked: false,
    retryAfterSeconds: 0,
    remainingAttempts: Math.max(0, MAX_FAILURES - a.failures.length),
  };
}

export function recordFailure(ip: string | null, email: string): ThrottleState {
  const now = Date.now();
  const k = key(ip, email);
  const a = attempts.get(k) ?? { failures: [], lockedUntil: null };
  prune(a, now);
  a.failures.push(now);

  if (a.failures.length >= MAX_FAILURES) {
    a.lockedUntil = now + LOCKOUT_MS;
    a.failures = [];
  }
  attempts.set(k, a);

  return a.lockedUntil
    ? { blocked: true, retryAfterSeconds: Math.ceil(LOCKOUT_MS / 1000), remainingAttempts: 0 }
    : { blocked: false, retryAfterSeconds: 0, remainingAttempts: MAX_FAILURES - a.failures.length };
}

export function recordSuccess(ip: string | null, email: string): void {
  attempts.delete(key(ip, email));
}
