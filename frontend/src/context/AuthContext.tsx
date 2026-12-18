import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { ApiError, authApi } from '../api/client';
import type { WhoAmIResponse } from '../api/types';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error';

interface AuthContextValue {
  status: AuthStatus;
  user: WhoAmIResponse | null;
  errorMessage: string | null;
  refresh: () => Promise<void>;
  login: (
    username: string,
    password: string,
    mfa?: { totp_code?: string; recovery_code?: string }
  ) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<WhoAmIResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const me = await authApi.whoami();
      setUser(me);
      setErrorMessage(null);
      setStatus('authenticated');
    } catch (err) {
      if (err instanceof ApiError && (err.statusCode === 401 || err.statusCode === 403)) {
        setUser(null);
        setErrorMessage(null);
        setStatus('unauthenticated');
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'Unable to reach Gantry API');
        setStatus('error');
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const login = useCallback(
    async (
      username: string,
      password: string,
      mfa?: { totp_code?: string; recovery_code?: string }
    ) => {
      await authApi.login(username, password, mfa);
      await refresh();
    },
    [refresh]
  );

  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      // ignore
    }
    setUser(null);
    setStatus('unauthenticated');
  }, []);

  return (
    <AuthContext.Provider value={{ status, user, errorMessage, refresh, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
