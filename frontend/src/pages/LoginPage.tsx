import React, { useState } from 'react';
import { AlertCircle, ArrowRight, KeyRound, User as UserIcon } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError('Enter both username and password.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] p-6">
      <div className="w-full max-w-[400px] g-surface overflow-hidden">
        {/* Top Brand Header */}
        <div className="px-6 py-5 border-b border-[var(--color-rule)] flex items-center gap-3.5">
          <img
            src="/logo.png"
            alt="Gantry"
            className="w-11 h-11 rounded-[var(--radius-sm)] border border-[var(--color-rule)] shrink-0"
          />
          <div className="min-w-0">
            <h1 className="text-xl font-bold tracking-[0.14em] text-[var(--color-ink)] leading-none">
              GANTRY
            </h1>
            <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-[var(--color-muted)] mt-1.5">
              Malware Analysis & Threat Triage
            </p>
          </div>
        </div>

        {/* Sign-in Form */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
            Operator Authentication
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-xs text-[var(--verdict-critical)]">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
              <span>{error}</span>
            </div>
          )}

          <div className="space-y-3">
            <div>
              <label
                htmlFor="login-username"
                className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
              >
                Username
              </label>
              <div className="relative">
                <UserIcon
                  className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                  strokeWidth={1.75}
                />
                <input
                  id="login-username"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="g-input pl-9!"
                  placeholder="admin"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
              >
                Password
              </label>
              <div className="relative">
                <KeyRound
                  className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                  strokeWidth={1.75}
                />
                <input
                  id="login-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="g-input pl-9!"
                  placeholder="Enter password"
                />
              </div>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="g-btn-primary w-full"
          >
            <span>{submitting ? 'Authenticating…' : 'Sign in'}</span>
            <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.75} />
          </button>
        </form>

        {/* Quiet Dev Credentials Hint */}
        <div className="px-6 py-3.5 border-t border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[11px] text-[var(--color-muted)] leading-relaxed">
          <span className="font-medium text-[var(--color-ink-2)]">Local dev default:</span>{' '}
          <code className="font-mono text-[var(--color-ink)]">admin</code> /{' '}
          <code className="font-mono text-[var(--color-ink)]">gantry-admin</code> (or check server
          startup logs / <code className="font-mono text-[var(--color-ink-2)]">GANTRY_ADMIN_PASSWORD</code>).
        </div>
      </div>
    </div>
  );
}
