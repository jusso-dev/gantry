import React, { useState } from 'react';
import { AlertCircle, ArrowRight, KeyRound, Moon, ShieldCheck, Sun, User as UserIcon } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';

export function LoginPage() {
  const { login } = useAuth();
  const { theme, toggleTheme } = useTheme();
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
    <div className="min-h-screen relative flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] p-6">
      {/* Subtle Theme Switch */}
      <button
        type="button"
        onClick={toggleTheme}
        title={`Switch to ${theme === 'dark' ? 'Light Executive' : 'Midnight Marine Dark'} theme`}
        className="fixed top-4 right-4 inline-flex items-center justify-center w-8 h-8 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-2)] text-[var(--color-ink-2)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer"
        aria-label="Toggle theme"
      >
        {theme === 'dark' ? (
          <Sun className="w-4 h-4" strokeWidth={1.5} />
        ) : (
          <Moon className="w-4 h-4" strokeWidth={1.5} />
        )}
      </button>

      <div className="w-full max-w-[420px] g-surface overflow-hidden">
        {/* Precision Teal Top Hairline */}
        <div className="h-[2px] w-full bg-[var(--color-rail-accent)]" />

        {/* Deep Marine Executive Brand Header */}
        <div className="px-6 py-5 border-b border-[var(--color-rail-rule)] bg-[var(--color-rail-bg)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3.5 min-w-0">
            <img
              src="/logo.png"
              alt="Gantry"
              className="w-10 h-10 rounded-[var(--radius-sm)] border border-[var(--color-rail-rule)] shrink-0"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-[0.14em] text-[var(--color-rail-ink)] leading-none">
                  GANTRY
                </h1>
                <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rail-rule)] bg-[var(--color-rail-surface)] font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--color-rail-accent)]">
                  CDR
                </span>
              </div>
              <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-[var(--color-rail-muted)] mt-1.5">
                Zero-Trust CDR &amp; Malware Triage
              </p>
            </div>
          </div>
          <ShieldCheck className="w-5 h-5 text-[var(--color-rail-accent)] shrink-0" strokeWidth={1.5} />
        </div>

        {/* Sign-in Form */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
              Operator Sign In
            </span>
            <span className="font-mono text-[10px] text-[var(--color-muted)]">
              API v4 · Local Session
            </span>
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
            <span>{submitting ? 'Authenticating…' : 'Sign in to Portal'}</span>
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
