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
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
          Account & API Keys
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Operator profile, clearance, interface preferences, and programmatic API credentials.
        </p>
      </div>

      {/* Profile & Preferences */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <UserIcon className="w-4 h-4 text-sky-500" />
            Operator Profile
          </div>
          <dl className="space-y-2 text-xs">
            <div className="flex justify-between">
              <dt className="text-slate-500">Username</dt>
              <dd className="font-mono font-semibold">{user?.username}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Display Name</dt>
              <dd>{user?.name || user?.username}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Clearance</dt>
              <dd>
                <ClassificationBadge classification={user?.classification} size="xs" />
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-500">Roles</dt>
              <dd className="font-mono">{(user?.roles ?? ['user']).join(', ')}</dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <div className="text-sm font-semibold">Console Theme</div>
          <p className="text-xs text-slate-500">
            Choose between the dark-first SOC theme or high-contrast light mode.
          </p>
          <div className="grid grid-cols-2 gap-2 pt-1">
            <button
              type="button"
              onClick={() => setTheme('dark')}
              className={`flex items-center justify-center gap-2 py-2.5 rounded-lg border text-xs font-semibold transition-colors ${
                theme === 'dark'
                  ? 'border-sky-500 bg-sky-500/15 text-sky-600 dark:text-sky-300'
                  : 'border-slate-200 dark:border-slate-800 text-slate-500'
              }`}
            >
              <Moon className="w-4 h-4" /> Dark Console
            </button>
            <button
              type="button"
              onClick={() => setTheme('light')}
              className={`flex items-center justify-center gap-2 py-2.5 rounded-lg border text-xs font-semibold transition-colors ${
                theme === 'light'
                  ? 'border-sky-500 bg-sky-500/15 text-sky-600 dark:text-sky-300'
                  : 'border-slate-200 dark:border-slate-800 text-slate-500'
              }`}
            >
              <Sun className="w-4 h-4" /> Light Mode
            </button>
          </div>
        </div>
      </div>

      {/* API Keys Generator & Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <KeyRound className="w-4 h-4 text-sky-500" />
          API Keys
        </div>
        <p className="text-xs text-slate-500">
          Authenticate CLI tools, CI pipelines, or MCP clients using{' '}
          <code className="font-mono">X-User</code> + <code className="font-mono">X-Apikey</code>{' '}
          or <code className="font-mono">Authorization: Bearer &lt;key&gt;</code>.
        </p>

        <form onSubmit={handleCreateKey} className="flex flex-wrap items-end gap-3 pt-1">
          <div className="flex-1 min-w-[200px]">
            <label className="block text-xs font-medium mb-1">Key Name</label>
            <input
              type="text"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="e.g. mcp_agent_key"
              className="w-full px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono text-xs"
            />
          </div>
          <div>
            <div className="text-xs font-medium mb-1">ACL Permissions</div>
            <div className="flex items-center gap-2">
              {(['R', 'W', 'E'] as const).map((perm) => (
                <label
                  key={perm}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono cursor-pointer ${
                    acl.includes(perm)
                      ? 'border-sky-500 bg-sky-500/15 text-sky-700 dark:text-sky-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-500'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={acl.includes(perm)}
                    onChange={() => toggleAcl(perm)}
                    className="hidden"
                  />
                  {perm}
                </label>
              ))}
            </div>
          </div>
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" />
            {creating ? 'Generating…' : 'Generate Key'}
          </button>
        </form>

        <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-2.5">Key Name</th>
                <th className="px-4 py-2.5">ACL</th>
                <th className="px-4 py-2.5 text-right">Revoke</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {apiKeys.map(([name, rec]) => (
                <tr key={name}>
                  <td className="px-4 py-2.5 font-mono font-semibold">{name}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex gap-1">
                      {(rec.acl ?? []).map((p) => (
                        <span
                          key={p}
                          className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px]"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => void handleRevoke(name)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Revoke
                    </button>
                  </td>
                </tr>
              ))}
              {apiKeys.length === 0 && (
                <tr>
                  <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                    No active API keys.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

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
            className="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
          >
            Done
          </button>
        }
      >
        {generatedKey && (
          <div className="space-y-3 text-xs">
            <p className="text-amber-600 dark:text-amber-400 font-medium">
              This secret will only be displayed once. Store it securely before closing this dialog.
            </p>
            <div className="flex items-center justify-between gap-2 p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono break-all">
              <span>{generatedKey.apikey}</span>
              <CopyButton value={generatedKey.apikey} label="Copy" />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
