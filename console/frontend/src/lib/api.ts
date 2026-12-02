// The only place the console talks to the backend.
//
// Requests go to the console's own origin (/api). The session is an HttpOnly
// cookie the browser attaches by itself: this code never sees it, stores
// nothing about it, and so there is nothing here for an injected script to
// steal. Each state-changing request carries the X-Trace-Request header the
// backend requires as its cross-site-request defence.

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, message: string, code: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

type Listener = (code: "unauthenticated" | "password_change_required") => void;
let onAuthProblem: Listener = () => {};
/** The auth provider registers here to hear about an expired session. */
export function setAuthListener(listener: Listener) {
  onAuthProblem = listener;
}

async function request<T>(method: "GET" | "POST", path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: "same-origin",
      headers: method === "POST" ? { "Content-Type": "application/json", "X-Trace-Request": "1" } : undefined,
      body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
      signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "Can't reach the TRACE backend.", "network");
  }
  const json = (await res.json().catch(() => null)) as { ok?: boolean; error?: string; code?: string; requestId?: string } | null;
  if (!res.ok || !json || json.ok === false) {
    const code = json?.code ?? "error";
    if (code === "unauthenticated" || code === "password_change_required") onAuthProblem(code);
    throw new ApiError(res.status, json?.error ?? `Request failed (${res.status}).`, code, json?.requestId);
  }
  return json as T;
}

export async function rpc<T>(name: string, params?: object, signal?: AbortSignal): Promise<T> {
  const body = await request<{ result: T }>("POST", `/rpc/${name}`, { params: params ?? {} }, signal);
  return body.result;
}

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: string;
  perms: string[];
  mustChangePassword: boolean;
}

export const authApi = {
  me: () => request<{ user: AuthUser }>("GET", "/auth/me").then((r) => r.user),
  login: (email: string, password: string) => request<{ user: AuthUser }>("POST", "/auth/login", { email, password }).then((r) => r.user),
  logout: () => request<{ ok: true }>("POST", "/auth/logout"),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ otherSessionsEnded: number }>("POST", "/auth/password", { currentPassword, newPassword }),
};

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.requestId ? `${e.message} (reference ${e.requestId.slice(0, 8)})` : e.message;
  return e instanceof Error ? e.message : String(e);
}
