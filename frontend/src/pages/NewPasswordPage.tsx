import React, { useState } from 'react';
import { AlertCircle } from 'lucide-react';
import { userApi } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

const FIELDS = [
  { id: 'current', label: 'Password you were given', autoComplete: 'current-password' },
  { id: 'next', label: 'New password', autoComplete: 'new-password' },
  { id: 'again', label: 'New password again', autoComplete: 'new-password' },
] as const;

type Field = (typeof FIELDS)[number]['id'];

/** Shown in place of the console until somebody replaces a password that another person knows. */
export function NewPasswordPage() {
  const { user, refresh, logout } = useAuth();
  const toast = useToast();
  const [values, setValues] = useState<Record<Field, string>>({ current: '', next: '', again: '' });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const problem = () => {
    if (!values.current || !values.next || !values.again) return 'Fill in all three fields.';
    if (values.next !== values.again) return 'The new passwords are not the same.';
    if (values.next === values.current) return 'Choose a password that is different from the one you were given.';
    if (values.next.length < 8) return 'Use at least 8 characters.';
    return null;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const found = problem();
    setError(found);
    if (found || !user) return;
    setSaving(true);
    try {
      await userApi.save(user.username, {
        current_password: values.current,
        password: values.next,
      });
      toast.success('Your new password is set.');
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The password could not be changed.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <main className="min-h-screen flex flex-col items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] px-4 py-10">
      <div className="w-full max-w-[380px] space-y-6">
        <div className="flex items-center gap-2.5">
          <img
            src="/logo.png"
            alt=""
            className="w-7 h-7 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)]"
          />
          <span
            className="text-[15px] font-semibold tracking-[-0.015em]"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Gantry
          </span>
        </div>

        <div className="g-surface p-6 space-y-5">
          <div>
            <h1 className="text-[17px] font-semibold tracking-[-0.015em]">Choose a new password</h1>
            <p className="text-xs text-[var(--color-muted)] mt-1">
              Somebody else may know the password you signed in with as{' '}
              <span className="font-medium text-[var(--color-ink-2)]">{user?.username}</span>. Replace
              it to continue.
            </p>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4" noValidate>
            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-xs text-[var(--verdict-critical)]"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
                <span>{error}</span>
              </div>
            )}
            {/* So that a password manager saves the new password under the right name. */}
            <input
              type="text"
              name="username"
              autoComplete="username"
              value={user?.username ?? ''}
              readOnly
              hidden
            />
            <div className="space-y-3.5">
              {FIELDS.map((field, index) => (
                <div key={field.id}>
                  <label
                    htmlFor={`new-password-${field.id}`}
                    className="block text-xs font-medium text-[var(--color-ink-2)] mb-1.5"
                  >
                    {field.label}
                  </label>
                  <input
                    id={`new-password-${field.id}`}
                    type="password"
                    autoFocus={index === 0}
                    autoComplete={field.autoComplete}
                    value={values[field.id]}
                    onChange={(e) => setValues({ ...values, [field.id]: e.target.value })}
                    className="g-input"
                  />
                </div>
              ))}
            </div>
            <button type="submit" disabled={saving} className="g-btn-primary w-full">
              {saving ? 'Saving…' : 'Set password and continue'}
            </button>
          </form>
        </div>

        <button
          type="button"
          onClick={() => void logout()}
          className="text-[11px] text-[var(--color-link)] hover:underline cursor-pointer"
        >
          Sign out
        </button>
      </div>
    </main>
  );
}
