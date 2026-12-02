import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { authApi, setAuthListener, type AuthUser } from "./api";
import { setLiveWanted } from "./live";
import { clearCache } from "./query";

// Who is signed in. Nothing about the session is kept in the browser's
// storage: on load the console asks the backend, which reads the HttpOnly
// session cookie. The permissions here only decide what to *show*; the
// backend checks every call itself.

interface AuthState {
  /** undefined while the first check is in flight. */
  user: AuthUser | null | undefined;
  login: (email: string, password: string) => Promise<AuthUser>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  can: (module: string, action: string) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null | undefined>(undefined);

  const refresh = useCallback(async () => {
    try {
      setUser(await authApi.me());
    } catch {
      setUser(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
    // Any call can discover that the session ended (expired, revoked by an
    // administrator, account disabled). Drop to the sign-in page at once.
    setAuthListener((code) => {
      if (code === "unauthenticated") {
        clearCache();
        setUser(null);
      } else {
        void refresh();
      }
    });
  }, [refresh]);

  useEffect(() => {
    setLiveWanted(Boolean(user && !user.mustChangePassword));
  }, [user]);

  const login = useCallback(async (email: string, password: string) => {
    clearCache();
    const u = await authApi.login(email, password);
    setUser(u);
    return u;
  }, []);

  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } finally {
      clearCache();
      setUser(null);
    }
  }, []);

  const value = useMemo<AuthState>(
    () => ({
      user,
      login,
      logout,
      refresh,
      can: (module, action) => {
        const perms = user?.perms ?? [];
        return perms.includes(`${module}:${action}`) || perms.includes(`${module}:admin`);
      },
    }),
    [user, login, logout, refresh]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react/only-export-components
export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
