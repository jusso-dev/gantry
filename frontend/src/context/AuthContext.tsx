import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { ApiError, SIGN_IN_NEEDED_EVENT, authApi } from '../api/client';
import type { WhoAmIResponse } from '../api/types';
import { hasUnreportedInput, msSinceInput, trackInput } from '../lib/activity';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error';

interface AuthContextValue {
  status: AuthStatus;
  user: WhoAmIResponse | null;
  errorMessage: string | null;
  /** The server is fine, and only had too many requests from this address. */
  isBusy: boolean;
  /** Why the person is back at the sign-in page, if they did not sign out themselves. */
  signedOutNotice: string | null;
  refresh: () => Promise<void>;
  login: (
    username: string,
    password: string,
    mfa?: { totp_code?: string; recovery_code?: string }
  ) => Promise<void>;
  logout: () => Promise<void>;
}

/** After how long to try again when the server cannot be reached. */
const RETRY_SECS = 10;

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<WhoAmIResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  /** Set if the server is fine, and only had too many requests. */
  const [isBusy, setIsBusy] = useState(false);
  const [signedOutNotice, setSignedOutNotice] = useState<string | null>(null);
  const idleSecs = user && !user.no_auth ? user.session_idle_secs ?? 0 : 0;

  const retry = useRef<number | undefined>(undefined);
  const refresh = useCallback(async () => {
    window.clearTimeout(retry.current);
    try {
      const me = await authApi.whoami();
      setUser(me);
      setErrorMessage(null);
      setSignedOutNotice(null);
      setStatus('authenticated');
    } catch (err) {
      if (err instanceof ApiError && (err.statusCode === 401 || err.statusCode === 403)) {
        setUser(null);
        setErrorMessage(null);
        setStatus('unauthenticated');
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'Unable to reach Gantry API');
        setIsBusy(err instanceof ApiError && err.statusCode === 429);
        setStatus('error');
        window.clearTimeout(retry.current);
        const wait = (err instanceof ApiError && err.retryAfterSecs) || RETRY_SECS;
        retry.current = window.setTimeout(() => void refresh(), wait * 1000);
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Leaving the page up after the session ends would keep showing files to whoever is there.
  useEffect(() => {
    if (status !== 'authenticated') return;

    // A check can finish after somebody has signed out and in again, when it no longer applies.
    let current = true;
    const checkSession = async () => {
      try {
        await authApi.whoami();
      } catch (err) {
        if (!current || !(err instanceof ApiError) || err.statusCode !== 401) return;
        const wasIdle = idleSecs > 0 && msSinceInput() >= (idleSecs - 60) * 1000;
        setSignedOutNotice(
          wasIdle
            ? `You were signed out after ${Math.round(idleSecs / 60)} minutes without activity.`
            : 'Your session has ended. Sign in again to continue.'
        );
        setUser(null);
        setStatus('unauthenticated');
      }
    };

    let checking = false;
    const onSignInNeeded = () => {
      // The check itself fires this event when the session has ended.
      if (checking) return;
      checking = true;
      void checkSession().finally(() => {
        checking = false;
      });
    };

    const stopTracking = trackInput();
    window.addEventListener(SIGN_IN_NEEDED_EVENT, onSignInNeeded);
    const timer = window.setInterval(() => {
      if (idleSecs <= 0) return;
      if (hasUnreportedInput()) {
        authApi.reportInput().catch(() => undefined);
      } else if (msSinceInput() >= idleSecs * 1000) {
        // Somebody may be active in another tab, so ask the server.
        onSignInNeeded();
      }
    }, 20_000);
    return () => {
      current = false;
      stopTracking();
      window.removeEventListener(SIGN_IN_NEEDED_EVENT, onSignInNeeded);
      window.clearInterval(timer);
    };
  }, [status, idleSecs]);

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
    <AuthContext.Provider
      value={{ status, user, errorMessage, isBusy, signedOutNotice, refresh, login, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
