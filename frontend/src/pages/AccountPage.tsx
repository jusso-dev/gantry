import { useCallback, useEffect, useState } from 'react';
import { KeyRound, Moon, Plus, Sun, Trash2, User as UserIcon } from 'lucide-react';
import { authApi, userApi } from '../api/client';
import type { User } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { Modal } from '../components/Modal';

export function AccountPage() {
  const { user } = useAuth();
  const { theme, setTheme } = useTheme();
  const toast = useToast();

  const [profile, setProfile] = useState<User | null>(null);
  const [keyName, setKeyName] = useState('');
  const [acl, setAcl] = useState<string[]>(['R', 'W']);
  const [creating, setCreating] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<{ name: string; apikey: string } | null>(null);

  const loadProfile = useCallback(async () => {
    if (!user?.username) return;
    try {
      const u = await userApi.get(user.username);
      setProfile(u);
    } catch {
      // ignore
    }
  }, [user?.username]);

  useEffect(() => {
    void loadProfile();
  }, [loadProfile]);

  const toggleAcl = (perm: string) => {
    setAcl((prev) => (prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm]));
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyName.trim()) {
      toast.error('Enter an API key name.');
      return;
    }
    if (acl.length === 0) {
      toast.error('Select at least one permission (R, W, E).');
      return;
    }
    setCreating(true);
    try {
      const res = await authApi.createApiKey(keyName.trim(), acl);
      setGeneratedKey({ name: res.name, apikey: res.apikey });
      setKeyName('');
      toast.success(`API key "${res.name}" generated`);
      void loadProfile();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create API key');
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (name: string) => {
    if (!window.confirm(`Revoke API key "${name}"?`)) return;
    try {
      await authApi.deleteApiKey(name);
      toast.success(`Revoked API key "${name}"`);
      void loadProfile();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke key');
    }
  };

  const apiKeys = Object.entries(profile?.api_keys ?? {});

  return (
    <div className="space-y-5 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
          Account & API Keys
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Operator profile, clearance, interface preferences, and programmatic API credentials.
        </p>
      </div>

      {/* Profile & Console Theme */}
      <div className="g-surface overflow-hidden grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)]">
        {/* Operator Profile */}
        <section>
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-2">
              <UserIcon className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
              <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
                Operator Profile
              </h2>
            </div>
          </div>
          <dl className="divide-y divide-[var(--color-rule)] text-xs">
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Username</dt>
              <dd className="font-mono font-semibold text-[var(--color-ink)]">{user?.username}</dd>
            </div>
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Display Name</dt>
              <dd className="text-[var(--color-ink)]">{user?.name || user?.username}</dd>
            </div>
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Clearance</dt>
              <dd>
                <ClassificationBadge classification={user?.classification} size="xs" />
              </dd>
            </div>
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Roles</dt>
              <dd className="font-mono text-[var(--color-ink-2)]">
                {(user?.roles ?? ['user']).join(', ')}
              </dd>
            </div>
          </dl>
        </section>

        {/* Console Theme */}
        <section className="flex flex-col">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              Console Theme
            </h2>
          </div>
          <div className="p-4 flex-1 flex flex-col justify-between gap-4">
            <p className="text-xs text-[var(--color-muted)] leading-relaxed">
              Choose between the default warm iron-charcoal dark workbench or warm archival paper light mode.
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setTheme('dark')}
                className={`flex items-center justify-center gap-2 h-9 rounded-[var(--radius-sm)] border text-xs font-semibold cursor-pointer whitespace-nowrap transition-colors duration-[140ms] ${
                  theme === 'dark'
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-ink)]'
                    : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                <Moon className="w-3.5 h-3.5" strokeWidth={1.75} />
                Dark Console
              </button>
              <button
                type="button"
                onClick={() => setTheme('light')}
                className={`flex items-center justify-center gap-2 h-9 rounded-[var(--radius-sm)] border text-xs font-semibold cursor-pointer whitespace-nowrap transition-colors duration-[140ms] ${
                  theme === 'light'
                    ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-ink)]'
                    : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                }`}
              >
                <Sun className="w-3.5 h-3.5" strokeWidth={1.75} />
                Light Mode
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* API Keys Generator & Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header bg-[var(--color-paper-inset)]">
          <div className="flex items-center gap-2">
            <KeyRound className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
            <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.06em] text-[var(--color-ink)]">
              API Keys
            </h2>
          </div>
          <span className="font-mono text-[11px] tabular-nums text-[var(--color-muted)]">
            {apiKeys.length} active
          </span>
        </div>

        <div className="p-4 border-b border-[var(--color-rule)] space-y-3.5">
          <p className="text-xs text-[var(--color-muted)]">
            Authenticate CLI tools, CI pipelines, or MCP clients using{' '}
            <code className="font-mono text-[var(--color-ink-2)]">X-User</code> +{' '}
            <code className="font-mono text-[var(--color-ink-2)]">X-Apikey</code> or{' '}
            <code className="font-mono text-[var(--color-ink-2)]">Authorization: Bearer &lt;key&gt;</code>.
          </p>

          <form onSubmit={handleCreateKey} className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[200px]">
              <label className="block text-xs font-medium text-[var(--color-ink-2)] mb-1">
                Key Name
              </label>
              <input
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="e.g. mcp_agent_key"
                className="g-input font-mono text-xs"
              />
            </div>
            <div>
              <div className="text-xs font-medium text-[var(--color-ink-2)] mb-1">
                ACL Permissions
              </div>
              <div className="flex items-center gap-1.5">
                {(['R', 'W', 'E'] as const).map((perm) => {
                  const active = acl.includes(perm);
                  return (
                    <label
                      key={perm}
                      className={`inline-flex items-center justify-center h-9 w-9 rounded-[var(--radius-sm)] border text-xs font-mono font-semibold cursor-pointer select-none transition-colors duration-[140ms] ${
                        active
                          ? 'border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-accent)]'
                          : 'border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() => toggleAcl(perm)}
                        className="sr-only"
                      />
                      {perm}
                    </label>
                  );
                })}
              </div>
            </div>
            <button type="submit" disabled={creating} className="g-btn-primary">
              <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              {creating ? 'Generating…' : 'Generate key'}
            </button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="bg-[var(--color-paper-inset)] border-b border-[var(--color-rule)] font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Key Name</th>
                <th className="px-4 py-2 font-medium">ACL</th>
                <th className="px-4 py-2 font-medium text-right">Revoke</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {apiKeys.map(([name, rec]) => (
                <tr key={name} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-mono font-semibold text-[var(--color-ink)]">
                    {name}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="flex gap-1">
                      {(rec.acl ?? []).map((p) => (
                        <span
                          key={p}
                          className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] font-mono text-[10px]"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => void handleRevoke(name)}
                      className="g-btn-danger h-7! px-2.5! text-[11px]!"
                    >
                      <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                      Revoke
                    </button>
                  </td>
                </tr>
              ))}
              {apiKeys.length === 0 && (
                <tr>
                  <td colSpan={3} className="px-4 py-8 text-center text-[var(--color-muted)]">
                    No active API keys.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Copy-Once API Key Modal */}
      <Modal
        open={generatedKey !== null}
        onClose={() => setGeneratedKey(null)}
        title="API Key Created — Copy Now"
        subtitle={generatedKey?.name}
        footer={
          <button
            type="button"
            onClick={() => setGeneratedKey(null)}
            className="g-btn-primary"
          >
            Done
          </button>
        }
      >
        {generatedKey && (
          <div className="space-y-3 text-xs">
            <p className="text-[var(--verdict-suspicious)] font-medium">
              This secret will only be displayed once. Store it securely before closing this dialog.
            </p>
            <div className="g-surface-inset flex items-center justify-between gap-2 p-3 font-mono text-[var(--color-ink)] break-all">
              <span>{generatedKey.apikey}</span>
              <CopyButton value={generatedKey.apikey} label="Copy" />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
