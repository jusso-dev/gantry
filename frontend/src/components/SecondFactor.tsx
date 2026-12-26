import React, { useCallback, useEffect, useState } from 'react';
import { Copy } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { copyTextToClipboard } from '../lib/clipboard';
import { asBoolean, asNullableString, asNumber, asRecord, asString, asStringArray } from '../lib/records';
import { Field } from './Field';
import { StatusDot } from './StatusDot';

interface MfaStatus {
  enabled: boolean;
  enrolled: boolean;
  verified: boolean;
  remaining_recovery_codes: number;
  enrolled_at: string | null;
  last_verified_at: string | null;
  signed_in_with_mfa: boolean;
  single_sign_on: boolean;
}

interface MfaEnrollResponse {
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

function normalizeMfaStatus(raw: unknown): MfaStatus {
  const o = asRecord(raw);
  const enabled = asBoolean(o.enabled, false);
  // `pending` is true when a secret was issued by /mfa/enroll but not yet verified.
  const pending = !enabled && asBoolean(o.pending, false);
  return {
    enabled,
    enrolled: enabled || pending,
    verified: enabled,
    remaining_recovery_codes: asNumber(
      o.recovery_codes_remaining,
      asNumber(o.remaining_recovery_codes, 0)
    ),
    enrolled_at: asNullableString(o.enrolled_at),
    last_verified_at: asNullableString(o.last_verified_at),
    signed_in_with_mfa: asBoolean(o.signed_in_with_mfa, false),
    single_sign_on: asBoolean(o.single_sign_on, false),
  };
}

/** The second factor of whoever is signed in. */
export function SecondFactor() {
  const toast = useToast();
  const { user } = useAuth();
  // With authentication on, the server requires the account password to enrol or disable MFA.
  const passwordRequired = !user?.no_auth;
  const [mfaStatus, setMfaStatus] = useState<MfaStatus | null>(null);
  const [loadingMfa, setLoadingMfa] = useState(false);
  const [enrollingMfa, setEnrollingMfa] = useState(false);
  // Single sign-on never asks for a Gantry code, so having one does not help these people.
  const ssoHandlesMfa = Boolean(mfaStatus?.single_sign_on);
  const showsTotp = Boolean(mfaStatus && (!ssoHandlesMfa || mfaStatus.enrolled));
  const [showEnrollForm, setShowEnrollForm] = useState(false);
  const [enrollPassword, setEnrollPassword] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [verifyingMfa, setVerifyingMfa] = useState(false);
  const [disableCode, setDisableCode] = useState('');
  const [disablingMfa, setDisablingMfa] = useState(false);
  const [showDisableForm, setShowDisableForm] = useState(false);

  const [error, setError] = useState<string | null>(null);

  const loadMfaStatus = useCallback(async () => {
    setLoadingMfa(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/mfa/status');
      setMfaStatus(normalizeMfaStatus(raw));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gantry could not tell whether two-factor authentication is on');
    } finally {
      setLoadingMfa(false);
    }
  }, []);

  useEffect(() => {
    void loadMfaStatus();
  }, [loadMfaStatus]);

  const handleEnrollMfa = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (passwordRequired && !enrollPassword) {
      toast.error('Enter your password.');
      return;
    }
    setEnrollingMfa(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/mfa/enroll', {
        method: 'POST',
        body: passwordRequired ? { current_password: enrollPassword } : {},
      });
      const o = asRecord(raw);
      const enrolled: MfaEnrollResponse = {
        secret: asString(o.secret_b32, asString(o.secret, asString(o.base32_secret, ''))),
        otpauth_uri: asString(o.otpauth_uri, asString(o.uri, '')),
        recovery_codes: asStringArray(o.recovery_codes),
      };
      setEnrollment(enrolled);
      setEnrollPassword('');
      setShowEnrollForm(false);
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Two-factor authentication could not be set up');
    } finally {
      setEnrollingMfa(false);
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = verifyCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      toast.error('Enter the 6 digits that the app shows.');
      return;
    }
    setVerifyingMfa(true);
    try {
      await apiRequest<unknown>('/api/v4/auth/mfa/verify', {
        method: 'POST',
        body: { totp_code: cleaned },
      });
      toast.success('Two-factor authentication is on.');
      setVerifyCode('');
      setEnrollment(null);
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'That code did not work');
    } finally {
      setVerifyingMfa(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = disableCode.trim();
    // A pending (unverified) enrollment can be cancelled without a code or password.
    const mfaActive = Boolean(mfaStatus?.enabled);
    if (mfaActive && !trimmed) {
      toast.error('Enter the 6 digits that the app shows, or a recovery code.');
      return;
    }
    if (passwordRequired && mfaActive && !disablePassword) {
      toast.error('Enter your password.');
      return;
    }
    setDisablingMfa(true);
    try {
      const digitsOnly = trimmed.replace(/\s+/g, '');
      const body: Record<string, string> = !trimmed
        ? {}
        : /^\d{6}$/.test(digitsOnly)
          ? { totp_code: digitsOnly }
          : { recovery_code: trimmed };
      if (passwordRequired && mfaActive && disablePassword) {
        body.current_password = disablePassword;
      }
      await apiRequest<unknown>('/api/v4/auth/mfa/disable', {
        method: 'POST',
        body,
      });
      toast.success(
        mfaActive
          ? 'Two-factor authentication is off.'
          : 'Cancelled.'
      );
      setDisableCode('');
      setDisablePassword('');
      setShowDisableForm(false);
      setEnrollment(null);
      await loadMfaStatus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Two-factor authentication could not be turned off');
    } finally {
      setDisablingMfa(false);
    }
  };

  return (
    <div className="space-y-3">
      {error && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <span>{error}</span>
          <button type="button" onClick={() => void loadMfaStatus()} className="g-btn-secondary h-7 px-2 text-[11px]">
            Try again
          </button>
        </div>
      )}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <div>
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Two-factor authentication
            </h2>
          </div>
        </div>

        {!mfaStatus && (
          <p className="p-4 text-xs text-[var(--color-muted)]">
            {loadingMfa ? 'Loading…' : 'Not known'}
          </p>
        )}

        {ssoHandlesMfa && (
          <div className="p-4 space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-xs font-semibold text-[var(--color-ink)]">
                Handled by your identity provider
              </span>
              <StatusDot
                label={
                  mfaStatus?.signed_in_with_mfa
                    ? 'Accepted at this sign-in'
                    : 'Not confirmed at this sign-in'
                }
                dotClass={
                  mfaStatus?.signed_in_with_mfa
                    ? 'bg-[var(--verdict-safe)]'
                    : 'bg-[var(--color-rule-strong)]'
                }
                textClass={
                  mfaStatus?.signed_in_with_mfa
                    ? 'text-[var(--verdict-safe)]'
                    : 'text-[var(--color-muted)]'
                }
              />
            </div>
            <p className="text-[11px] text-[var(--color-muted)] max-w-3xl">
              {mfaStatus?.signed_in_with_mfa
                ? 'You use single sign-on, so there is nothing to set up here.'
                : 'You use single sign-on, and your provider did not confirm that it asked for a second factor. This matters only if Gantry refuses to let you review a transfer. If it does, ask an administrator to check the provider’s second-factor setting, then sign out and sign in again.'}
              {mfaStatus?.enrolled &&
                ' The code below is asked for only when you sign in with a Gantry password.'}
            </p>
          </div>
        )}
        {showsTotp && (
        <div className="p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5 flex-wrap">
                <span className="text-xs font-semibold text-[var(--color-ink)]">
                  {mfaStatus?.enabled
                    ? 'On'
                    : mfaStatus?.enrolled
                      ? 'Enter a code from the app to finish'
                      : 'Off'}
                </span>
              </div>
              {mfaStatus?.enabled && (
                <p className="text-[11px] text-[var(--color-muted)] tabular-nums">
                  {mfaStatus.remaining_recovery_codes === 1
                    ? '1 recovery code left'
                    : `${mfaStatus.remaining_recovery_codes} recovery codes left`}
                </p>
              )}
            </div>

            <div className="flex items-center gap-2">
              {!mfaStatus?.enabled && (
                <button
                  type="button"
                  onClick={() =>
                    passwordRequired ? setShowEnrollForm((v) => !v) : void handleEnrollMfa()
                  }
                  disabled={enrollingMfa}
                  className="g-btn-secondary"
                >
                  {mfaStatus?.enrolled ? 'Set up again' : 'Set up'}
                </button>
              )}

              {(mfaStatus?.enabled || mfaStatus?.enrolled) && (
                <button
                  type="button"
                  onClick={() => setShowDisableForm((v) => !v)}
                  className="g-btn-secondary"
                >
                  {mfaStatus.enabled ? 'Turn off' : 'Cancel'}
                </button>
              )}
            </div>
          </div>

          {/* Password confirmation before a new TOTP secret is issued */}
          {showEnrollForm && passwordRequired && !mfaStatus?.enabled && (
            <form
              onSubmit={(e) => void handleEnrollMfa(e)}
              className="pt-4 border-t border-[var(--color-rule)] flex flex-wrap items-end gap-3"
            >
              <Field label="Your password" className="flex-1 min-w-[220px]">
                <input
                  type="password"
                  autoComplete="current-password"
                  value={enrollPassword}
                  onChange={(e) => setEnrollPassword(e.target.value)}
                  className="g-input text-xs max-w-[260px]"
                />
              </Field>
              <div className="flex items-center gap-2">
                <button type="submit" disabled={enrollingMfa} className="g-btn-primary h-9">
                  Continue
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowEnrollForm(false);
                    setEnrollPassword('');
                  }}
                  className="g-btn-secondary h-9"
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          {/* Enrollment Material (Base32 Secret, otpauth:// URI, Recovery Codes) */}
          {enrollment && (
            <div className="p-4 rounded-[var(--radius-sm)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3">
              <div className="text-xs font-semibold text-[var(--color-ink)]">
                Add this key to your authenticator app
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-2.5 border-t border-[var(--color-teal-rule)]">
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      Key
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.secret)) {
                          toast.success('Copied');
                        }
                      }}
                      className="g-btn-ghost h-6 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy
                    </button>
                  </div>
                  <div className="font-mono text-xs font-semibold text-[var(--color-ink)] break-all">
                    {enrollment.secret || '—'}
                  </div>
                </div>

                <div className="space-y-1 lg:border-l lg:border-[var(--color-teal-rule)] lg:pl-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      The same as an address
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.otpauth_uri)) {
                          toast.success('Copied');
                        }
                      }}
                      className="g-btn-ghost h-6 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy
                    </button>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--color-ink-2)] break-all">
                    {enrollment.otpauth_uri || '—'}
                  </div>
                </div>
              </div>

              {enrollment.recovery_codes.length > 0 && (
                <div className="pt-2.5 border-t border-[var(--color-teal-rule)] space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium text-[var(--color-muted)]">
                      Recovery codes. Keep them: each one works once if you lose the app, and Gantry shows them only now.
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (await copyTextToClipboard(enrollment.recovery_codes.join('\n'))) {
                          toast.success('Copied');
                        }
                      }}
                      className="g-btn-secondary h-7 px-2 text-[11px]"
                    >
                      <Copy className="w-3 h-3" strokeWidth={1.75} />
                      Copy all
                    </button>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                    {enrollment.recovery_codes.map((code) => (
                      <div
                        key={code}
                        className="px-2 py-1 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] font-mono text-xs text-center text-[var(--color-ink)]"
                      >
                        {code}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Verify 6-Digit Code Form */}
          {(enrollment || (mfaStatus?.enrolled && !mfaStatus.enabled)) && (
            <form
              onSubmit={(e) => void handleVerifyMfa(e)}
              className="pt-4 border-t border-[var(--color-rule)] flex flex-wrap items-end gap-3"
            >
              <Field label="The 6 digits that the app shows" className="flex-1 min-w-[200px]">
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={verifyCode}
                  onChange={(e) => setVerifyCode(e.target.value.replace(/[^0-9]/g, ''))}
                  placeholder="000000"
                  className="g-input font-mono text-sm tracking-[0.2em] max-w-[180px]"
                />
              </Field>
              <button type="submit" disabled={verifyingMfa} className="g-btn-primary h-9">
                Turn on
              </button>
            </form>
          )}

          {/* Disable MFA Confirmation Form */}
          {showDisableForm && (
            <form
              onSubmit={(e) => void handleDisableMfa(e)}
              className="pt-4 border-t border-[var(--color-rule)] flex flex-wrap items-end gap-3"
            >
              {mfaStatus?.enabled ? (
                <Field label="The 6 digits that the app shows, or a recovery code" className="flex-1 min-w-[220px]">
                  <input
                    type="text"
                    autoComplete="one-time-code"
                    value={disableCode}
                    onChange={(e) => setDisableCode(e.target.value)}
                    className="g-input text-xs max-w-[260px]"
                  />
                </Field>
              ) : (
                <p className="flex-1 min-w-[220px] text-xs text-[var(--color-ink-2)]">
                  The key that you were given stops working.
                </p>
              )}
              {passwordRequired && mfaStatus?.enabled && (
                <Field label="Current password" className="min-w-[200px]">
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={disablePassword}
                    onChange={(e) => setDisablePassword(e.target.value)}
                    className="g-input text-xs max-w-[220px]"
                  />
                </Field>
              )}
              <div className="flex items-center gap-2">
                <button type="submit" disabled={disablingMfa} className="g-btn-danger h-9">
                  {mfaStatus?.enabled ? 'Turn off' : 'Cancel the setup'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowDisableForm(false);
                    setDisablePassword('');
                  }}
                  className="g-btn-secondary h-9"
                >
                  Keep it
                </button>
              </div>
            </form>
          )}
        </div>
        )}
      </section>
    </div>
  );
}
