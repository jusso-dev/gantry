import { Link } from 'react-router-dom';
import { useCallback, useEffect, useState } from 'react';
import { Lock, Moon, Plus, Sun, Trash2 } from 'lucide-react';
import { authApi, userApi } from '../api/client';
import type { User } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { ConfirmModal, Modal } from '../components/Modal';
import { CheckField, Field } from '../components/Field';
import { useConfirm } from '../hooks/useConfirm';
import { passwordRule, rolesInWords } from '../lib/roles';

const KEY_PERMISSIONS = [
  { perm: 'R', label: 'Read', hint: 'Look things up. Enough for an agent that only searches.' },
  { perm: 'W', label: 'Write', hint: 'Submit files and change alerts and transfers that are open to you.' },
  {
    perm: 'E',
    label: 'Full access',
    hint: 'Everything that you can do, including administration. Includes the other two.',
  },
];

export function AccountPage() {
  const { user } = useAuth();
  const { theme, setTheme } = useTheme();
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();

  const [profile, setProfile] = useState<User | null>(null);
  const [keyName, setKeyName] = useState('');
  const [acl, setAcl] = useState<string[]>(['R']);
  const [creating, setCreating] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<{ name: string; apikey: string } | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [revoking, setRevoking] = useState(false);

  // Change password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  const [hasSecondFactor, setHasSecondFactor] = useState<boolean | null>(null);
  useEffect(() => {
    authApi
      .mfaStatus()
      .then((status) => setHasSecondFactor(status.enabled))
      .catch(() => {});
  }, []);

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
      toast.error('Choose what the key may do.');
      return;
    }
    if (profile?.api_keys && Object.prototype.hasOwnProperty.call(profile.api_keys, keyName.trim())) {
      toast.error(
        `An API key named "${keyName.trim()}" already exists. Revoke it first or choose another name.`
      );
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

  const confirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await authApi.deleteApiKey(revokeTarget);
      toast.success(`Revoked API key "${revokeTarget}"`);
      setRevokeTarget(null);
      void loadProfile();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke key');
    } finally {
      setRevoking(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user?.username) return;
    if (!currentPassword || !newPassword || !confirmPassword) {
      toast.error('Complete all password fields.');
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.error('New password and confirmation do not match.');
      return;
    }
    if (newPassword.length < 8) {
      toast.error('New password must be at least 8 characters.');
      return;
    }
    const isSure = await confirm({
      title: 'Change your password?',
      confirmLabel: 'Change password',
      variant: 'primary',
      message:
        'You are signed out on your other devices. All of your API keys are deleted, your share links stop working, and workflows that you made are turned off. This cannot be undone.',
    });
    if (!isSure) return;
    setChangingPassword(true);
    try {
      await userApi.save(user.username, {
        current_password: currentPassword,
        password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      toast.success(
        'Password updated. Your other sessions and all of your API keys have been revoked.'
      );
      void loadProfile();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update password');
    } finally {
      setChangingPassword(false);
    }
  };

  const apiKeys = Object.entries(profile?.api_keys ?? {});

  return (
    <div className="space-y-5 max-w-4xl">
      {confirmDialog}
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
          Account & API keys
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Profile, clearance, theme preference, and API credentials.
        </p>
      </div>

      {/* Profile & Console Theme */}
      <div className="g-surface overflow-hidden grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[var(--color-rule)]">
        {/* Operator Profile */}
        <section>
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Operator profile
            </h2>
          </div>
          <dl className="divide-y divide-[var(--color-rule)] text-xs">
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Username</dt>
              <dd className="font-semibold text-[var(--color-ink)]">{user?.username}</dd>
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
              <dt className="text-[var(--color-muted)]">Role</dt>
              <dd className="text-[var(--color-ink)]">{rolesInWords(user)}</dd>
            </div>
            <div className="flex items-center justify-between px-4 py-2.5">
              <dt className="text-[var(--color-muted)]">Two-factor authentication</dt>
              <dd>
                {user?.single_sign_on ? (
                  <span className="text-[var(--color-ink)]">Up to your identity provider</span>
                ) : (
                  <>
                    {hasSecondFactor !== null && (hasSecondFactor ? 'On' : 'Off')}{' '}
                    <Link
                      to="/transfers?tab=identity"
                      className="ml-1.5 font-medium text-[var(--color-ink)] underline underline-offset-2"
                    >
                      {hasSecondFactor ? 'Change' : 'Set up'}
                    </Link>
                  </>
                )}
              </dd>
            </div>
          </dl>
        </section>

        {/* Console Theme */}
        <section className="flex flex-col">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              Console theme
            </h2>
          </div>
          <div className="p-4 flex-1 flex flex-col justify-between gap-4">
            <p className="text-xs text-[var(--color-muted)] leading-relaxed">
              Switch between the light stone and dark graphite themes.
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

      {/* Change Password */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Change password
          </h2>
          {user?.no_auth && (
            <span className="text-[11px] font-medium text-[var(--color-muted)]">
              Local no-auth mode
            </span>
          )}
        </div>

        <form onSubmit={(e) => void handleChangePassword(e)} className="p-4 space-y-3.5">
          <p className="text-xs text-[var(--color-muted)] leading-relaxed">
            A new password signs you out on your other devices, deletes all of your API keys, stops your
            share links, and turns off workflows that you made.
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label
                htmlFor="account-current-password"
                className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
              >
                Current Password
              </label>
              <input
                id="account-current-password"
                type="password"
                autoComplete="current-password"
                disabled={Boolean(user?.no_auth) || changingPassword}
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                placeholder="Enter current password"
                className="g-input text-xs"
              />
            </div>

            <div>
              <label
                htmlFor="account-new-password"
                className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
              >
                New Password
              </label>
              <input
                id="account-new-password"
                type="password"
                autoComplete="new-password"
                disabled={Boolean(user?.no_auth) || changingPassword}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                                className="g-input text-xs"
              />
            </div>

            <div>
              <label
                htmlFor="account-confirm-password"
                className="block text-xs font-medium text-[var(--color-ink-2)] mb-1"
              >
                Confirm New Password
              </label>
              <input
                id="account-confirm-password"
                type="password"
                autoComplete="new-password"
                disabled={Boolean(user?.no_auth) || changingPassword}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter new password"
                className="g-input text-xs"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-[11px] text-[var(--color-muted)]">
              {passwordRule(user?.ism_password_policy)}
            </span>
            <button
              type="submit"
              disabled={Boolean(user?.no_auth) || changingPassword}
              className="g-btn-primary"
            >
              <Lock className="w-3.5 h-3.5" strokeWidth={1.75} />
              {changingPassword ? 'Updating…' : 'Update password'}
            </button>
          </div>
        </form>
      </section>

      {/* API Keys Generator & Ledger */}
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            API keys
          </h2>
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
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

          <form onSubmit={handleCreateKey} className="space-y-3.5">
            <Field label="Key Name" className="max-w-sm">
              <input
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="e.g. mcp_agent_key"
                className="g-input text-xs"
              />
            </Field>
            <fieldset className="space-y-2">
              <legend className="text-xs font-medium text-[var(--color-ink-2)] mb-1.5">
                What the key may do
              </legend>
              {KEY_PERMISSIONS.filter(({ perm }) => perm !== 'E' || user?.is_admin).map(
                ({ perm, label, hint }) => (
                  <CheckField
                    key={perm}
                    label={label}
                    hint={hint}
                    checked={acl.includes(perm)}
                    onChange={() => toggleAcl(perm)}
                  />
                )
              )}
            </fieldset>
            <button type="submit" disabled={creating} className="g-btn-primary">
              <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              {creating ? 'Generating…' : 'Generate key'}
            </button>
          </form>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[540px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2 font-medium">Key name</th>
                <th className="px-4 py-2 font-medium">Permissions</th>
                <th className="px-4 py-2 font-medium text-right">Revoke</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {apiKeys.map(([name, rec]) => (
                <tr key={name} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-semibold text-[var(--color-ink)]">
                    {name}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="flex gap-1">
                      {(rec.acl ?? []).map((p) => (
                        <span
                          key={p}
                          className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] font-semibold text-[10px]"
                        >
                          {KEY_PERMISSIONS.find(({ perm }) => perm === p)?.label ?? p}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => setRevokeTarget(name)}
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
        hasUnsaved="always"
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

      <ConfirmModal
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={confirmRevoke}
        title="Revoke API Key"
        confirmLabel={revoking ? 'Revoking…' : 'Revoke key'}
        busy={revoking}
        message={
          <>
            Revoke API key{' '}
            <span className="font-semibold text-[var(--color-ink)]">{revokeTarget}</span>? Any
            CLI, CI pipeline, or MCP integration using this credential will immediately fail
            authentication.
          </>
        }
      />
    </div>
  );
}
