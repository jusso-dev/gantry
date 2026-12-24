import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, Info, Moon, Sun } from 'lucide-react';
import { ApiError, authApi } from '../api/client';
import type { SsoProviderSummary } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';

function isMfaRequiredError(err: unknown): boolean {
  if (!(err instanceof ApiError) || err.statusCode !== 401) return false;
  if (!err.raw || typeof err.raw !== 'object') return false;
  const rawObj = err.raw as Record<string, unknown>;
  const resp = rawObj.api_response;
  if (resp && typeof resp === 'object' && (resp as Record<string, unknown>).mfa_required === true) {
    return true;
  }
  return false;
}

const SSO_ERRORS: Record<string, string> = {
  no_account:
    'Your organisation signed you in, but you do not have access to Gantry. Ask a Gantry administrator for help.',
  failed: 'Single sign-on did not work. Try again, or ask a Gantry administrator to check the audit log.',
};

/** The reason a single sign-on attempt sent the person back here, which is then removed from the address. */
function takeSsoError(): string | null {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('sso_error');
  if (!code) return null;
  params.delete('sso_error');
  const rest = params.toString();
  window.history.replaceState(null, '', window.location.pathname + (rest ? `?${rest}` : ''));
  return SSO_ERRORS[code] ?? SSO_ERRORS.failed;
}

export function LoginPage() {
  const { login, signedOutNotice } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [mfaStep, setMfaStep] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ssoProviders, setSsoProviders] = useState<SsoProviderSummary[]>([]);
  const [startingSso, setStartingSso] = useState<string | null>(null);

  useEffect(() => {
    const ssoError = takeSsoError();
    if (ssoError) setError(ssoError);
    // Without the list, people can still sign in with a password.
    authApi.ssoProviders().then(setSsoProviders, () => undefined);

    // Going back from the identity provider can bring this page back as it was left.
    const onShow = () => setStartingSso(null);
    window.addEventListener('pageshow', onShow);
    return () => window.removeEventListener('pageshow', onShow);
  }, []);

  const handleSso = async (id: string) => {
    setStartingSso(id);
    setError(null);
    try {
      const { authorize_url } = await authApi.startSso(id);
      window.location.assign(authorize_url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Single sign-on could not be started');
      setStartingSso(null);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError('Enter both username and password.');
      return;
    }
    if (mfaStep && !mfaCode.trim()) {
      setError(
        useRecovery
          ? 'Enter one of your single-use recovery codes.'
          : 'Enter your 6-digit authenticator code.'
      );
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const mfaPayload = mfaStep
        ? useRecovery
          ? { recovery_code: mfaCode.trim() }
          : { totp_code: mfaCode.trim().replace(/\s+/g, '') }
        : undefined;
      await login(username.trim(), password, mfaPayload);
    } catch (err) {
      if (isMfaRequiredError(err)) {
        setMfaStep(true);
        setMfaCode('');
        setError(null);
      } else {
        setError(err instanceof Error ? err.message : 'Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen relative flex flex-col items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] px-4 py-10">
      <button
        type="button"
        onClick={toggleTheme}
        title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        className="fixed top-4 right-4 inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors cursor-pointer"
        aria-label="Toggle theme"
      >
        {theme === 'dark' ? (
          <Sun className="w-4 h-4" strokeWidth={1.6} />
        ) : (
          <Moon className="w-4 h-4" strokeWidth={1.6} />
        )}
      </button>

      <div className="w-full max-w-[380px] space-y-6">
        <div className="flex items-center gap-2.5">
          <img
            src="/logo.png"
            alt="Gantry"
            className="w-7 h-7 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)]"
          />
          <span
            className="text-[15px] font-semibold tracking-[-0.015em] text-[var(--color-ink)]"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Gantry
          </span>
        </div>

        <div className="g-surface p-6 space-y-5">
          <div>
            <h1 className="text-[17px] font-semibold tracking-[-0.015em] text-[var(--color-ink)]">
              Sign in
            </h1>
            <p className="text-xs text-[var(--color-muted)] mt-1">
              {ssoProviders.length > 0
                ? 'Use your Gantry password or your organisation’s sign-in.'
                : 'Use your operator credentials to continue.'}
            </p>
          </div>

          {signedOutNotice && !error && (
            <div
              role="status"
              className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] px-3 py-2.5 text-xs text-[var(--verdict-info)]"
            >
              <Info className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
              <span>{signedOutNotice}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-xs text-[var(--verdict-critical)]"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
                <span>{error}</span>
              </div>
            )}

            <div className="space-y-3.5">
              <div>
                <label
                  htmlFor="login-username"
                  className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                >
                  Username
                </label>
                <input
                  id="login-username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="g-input"
                  placeholder="admin"
                />
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                >
                  Password
                </label>
                <input
                  id="login-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (mfaStep) {
                      setMfaStep(false);
                      setMfaCode('');
                    }
                  }}
                  className="g-input"
                  placeholder="Enter password"
                />
              </div>

              {mfaStep && (
                <div className="pt-3 border-t border-[var(--color-rule)] space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="login-mfa-code"
                      className="text-xs font-medium text-[var(--color-ink)]"
                    >
                      {useRecovery ? 'Recovery code' : 'Authenticator code'}
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        setUseRecovery((prev) => !prev);
                        setMfaCode('');
                        setError(null);
                      }}
                      className="text-xs text-[var(--color-link)] hover:underline cursor-pointer"
                    >
                      {useRecovery ? 'Use 6-digit code' : 'Use recovery code'}
                    </button>
                  </div>
                  <input
                    id="login-mfa-code"
                    type="text"
                    autoFocus
                    autoComplete="one-time-code"
                    inputMode={useRecovery ? 'text' : 'numeric'}
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    className="g-input font-mono tracking-widest"
                    placeholder={useRecovery ? 'XXXX-XXXX-XXXX' : '123456'}
                  />
                  <p className="text-[11px] text-[var(--color-muted)]">
                    {useRecovery
                      ? 'Enter one of the single-use recovery codes saved during enrollment.'
                      : 'Enter the 6-digit code from your authenticator app.'}
                  </p>
                </div>
              )}
            </div>

            <button type="submit" disabled={submitting} className="g-btn-primary w-full">
              {submitting
                ? 'Signing in…'
                : mfaStep
                  ? 'Verify and sign in'
                  : 'Sign in'}
            </button>
          </form>

          {ssoProviders.length > 0 && (
            <div className="space-y-2.5">
              <div className="flex items-center gap-3 text-[11px] text-[var(--color-muted)]">
                <span className="h-px flex-1 bg-[var(--color-rule)]" />
                or
                <span className="h-px flex-1 bg-[var(--color-rule)]" />
              </div>
              {ssoProviders.map((provider) => (
                <button
                  key={provider.id}
                  type="button"
                  onClick={() => void handleSso(provider.id)}
                  disabled={startingSso !== null}
                  className="g-btn-secondary w-full h-auto min-h-[2.125rem] py-1.5 whitespace-normal leading-snug"
                >
                  {startingSso === provider.id
                    ? `Opening ${provider.name}…`
                    : `Continue with ${provider.name}`}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--color-muted)] leading-relaxed">
          <span>
            Bootstrap password:{' '}
            <code className="font-mono text-[var(--color-ink-2)]">GANTRY_ADMIN_PASSWORD</code>
          </span>
          <Link to="/docs" className="text-[var(--color-link)] hover:underline whitespace-nowrap">
            Documentation →
          </Link>
        </div>
      </div>
    </div>
  );
}
