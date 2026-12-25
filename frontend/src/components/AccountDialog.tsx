import { useMemo, useState } from 'react';
import { userApi } from '../api/client';
import type { User } from '../api/types';
import { useToast } from '../context/ToastContext';
import { classificationChoices } from '../lib/classification';
import { useAuth } from '../context/AuthContext';
import { CheckField, Field } from './Field';
import { ConfirmModal, Modal } from './Modal';

const BASE_ROLES = ['submission_create', 'submission_view'];
const ADMIN_ROLE = 'administration';
const ROLES = [
  {
    role: 'approver',
    label: 'Approver',
    hint: 'Approves or rejects transfers that somebody else submitted.',
  },
  {
    role: 'auditor',
    label: 'Auditor',
    hint: 'Sees all transfers. With the highest clearance, also the audit log. Cannot approve.',
  },
];

const has = (roles: string[], role: string) =>
  roles.some((r) => r.trim().toLowerCase() === role);

/** Create an account, or change that of `account`. */
export function AccountDialog({
  account,
  onClose,
  onSaved,
}: {
  account: User | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { user: me } = useAuth();
  const toast = useToast();
  const { options, unrestricted } = useMemo(
    () => classificationChoices(me?.classification_definition),
    [me?.classification_definition]
  );
  const isOwn = account?.username === me?.username;

  const [username, setUsername] = useState('');
  const [name, setName] = useState(account?.name ?? '');
  const [email, setEmail] = useState(account?.email ?? '');
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [clearance, setClearance] = useState(account?.classification ?? unrestricted);
  const [isAdmin, setIsAdmin] = useState(account?.is_admin ?? false);
  const [roles, setRoles] = useState<string[]>(account?.roles ?? BASE_ROLES);
  const [isActive, setIsActive] = useState(account?.is_active ?? true);
  const [saving, setSaving] = useState(false);
  const [askReset, setAskReset] = useState(false);
  const [mfaEnabled, setMfaEnabled] = useState(account?.mfa_enabled ?? false);

  // Clearances with caveats or groups cannot be chosen here, but must not be lost either.
  const clearances = options.includes(clearance) ? options : [clearance, ...options];
  const signsOut =
    account !== null &&
    (password !== '' ||
      !isActive ||
      (account.is_admin && !isAdmin) ||
      ROLES.some(({ role }) => has(account.roles, role) && !has(roles, role)) ||
      (clearance !== account.classification &&
        (!options.includes(account.classification) ||
          options.indexOf(clearance) < options.indexOf(account.classification))));

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    const target = account?.username ?? username.trim();
    if (!target || (!account && !password)) {
      toast.error('Username and password are required.');
      return;
    }
    const others = roles.filter((role) => role !== ADMIN_ROLE);
    setSaving(true);
    try {
      await userApi.save(target, {
        name: name.trim() || target,
        email: email.trim(),
        ...(password ? { password, must_change_password: mustChange } : {}),
        // Not about oneself: then the server need not check whether an administrator remains.
        ...(isOwn
          ? {}
          : {
              classification: clearance,
              is_admin: isAdmin,
              is_active: isActive,
              roles: isAdmin ? [ADMIN_ROLE, ...others] : others,
            }),
        create_only: !account,
      });
      toast.success(account ? `Saved ${target}` : `Created user ${target}`);
      onSaved();
      onClose();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save the user');
    } finally {
      setSaving(false);
    }
  };

  const resetSecondFactor = async () => {
    if (!account) return;
    setSaving(true);
    try {
      await userApi.resetMfa(account.username);
      toast.success(`Reset the second factor of ${account.username}`);
      setMfaEnabled(false);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to reset the second factor');
    } finally {
      setSaving(false);
      setAskReset(false);
    }
  };

  return (
    <>
      <Modal
        open={!askReset}
        onClose={onClose}
        title={account ? `Edit ${account.username}` : 'Create Operator Account'}
        footer={
          <>
            <button type="button" onClick={onClose} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="account-form" disabled={saving} className="g-btn-primary">
              {account ? (saving ? 'Saving…' : 'Save') : saving ? 'Creating…' : 'Create user'}
            </button>
          </>
        }
      >
        <form id="account-form" onSubmit={(e) => void save(e)} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {!account && (
              <Field label="Username">
                <input
                  type="text"
                  required
                  autoComplete="off"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="jdoe"
                  className="g-input"
                />
              </Field>
            )}
            <Field label="Full Name">
              <input
                type="text"
                autoComplete="off"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Jane Doe"
                className="g-input"
              />
            </Field>
            <Field label="Email" className={account ? undefined : 'sm:col-span-2'}>
              <input
                type="email"
                autoComplete="off"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.org"
                className="g-input"
              />
            </Field>
          </div>

          {account?.single_sign_on && (
            <p className="text-[11px] text-[var(--color-muted)]">
              Signs in through single sign-on. If the provider has group mappings, they set the roles and
              clearance again at each sign-in.
            </p>
          )}

          {isOwn ? (
            <p className="text-[11px] text-[var(--color-muted)]">
              This is your own account. Another administrator can change its access. Change your password
              on the Account page.
            </p>
          ) : (
            <>
              <Field
                label="Max Classification"
                hint="They cannot see anything that has a higher marking."
              >
                <select
                  value={clearance}
                  onChange={(e) => setClearance(e.target.value)}
                  className="g-input"
                >
                  {clearances.map((marking) => (
                    <option key={marking} value={marking}>
                      {marking}
                    </option>
                  ))}
                </select>
              </Field>

              <fieldset className="space-y-2">
                <legend className="text-xs font-medium text-[var(--color-ink-2)] mb-1.5">Roles</legend>
                <CheckField
                  label="Administrator"
                  hint="Can change every setting and account, and review transfers."
                  checked={isAdmin}
                  onChange={setIsAdmin}
                />
                {ROLES.map(({ role, label, hint }) => (
                  <CheckField
                    key={role}
                    label={label}
                    hint={hint}
                    checked={has(roles, role)}
                    onChange={(checked) =>
                      setRoles(
                        checked
                          ? [...roles, role]
                          : roles.filter((r) => r.trim().toLowerCase() !== role)
                      )
                    }
                  />
                ))}
              </fieldset>

              {!account?.single_sign_on && (
                <div className="space-y-2">
                  <Field
                    label={account ? 'New Password (optional)' : 'Initial Password'}
                    hint={account ? 'Leave this empty to keep the password they have.' : undefined}
                  >
                    <input
                      type="password"
                      required={!account}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="g-input"
                    />
                  </Field>
                  {(!account || password !== '') && (
                    <CheckField
                      label={
                        account
                          ? 'Ask for a new password at the next sign-in'
                          : 'Ask for a new password at first sign-in'
                      }
                      checked={mustChange}
                      onChange={setMustChange}
                    />
                  )}
                </div>
              )}

              {account && (
                <>
                  <div className="flex items-center justify-between gap-3 border-t border-[var(--color-rule)] pt-3 text-xs text-[var(--color-ink-2)]">
                    <span>Two-factor authentication: {mfaEnabled ? 'on' : 'not set up'}</span>
                    {mfaEnabled && (
                      <button
                        type="button"
                        onClick={() => setAskReset(true)}
                        className="g-btn-secondary h-7! px-2.5! text-[11px]!"
                      >
                        Reset
                      </button>
                    )}
                  </div>
                  <CheckField
                    label="Account is active"
                    hint="Somebody whose account is not active cannot sign in. Their files and history stay."
                    checked={isActive}
                    onChange={setIsActive}
                  />
                </>
              )}

              {signsOut && (
                <p
                  role="status"
                  className="rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] px-3 py-2 text-[11px] text-[var(--color-ink-2)]"
                >
                  Saving signs {account?.username} out everywhere, deletes their API keys, revokes their
                  share links, and turns off workflows that they made.
                </p>
              )}
            </>
          )}
        </form>
      </Modal>

      <ConfirmModal
        open={askReset}
        onClose={() => setAskReset(false)}
        onConfirm={resetSecondFactor}
        busy={saving}
        title="Reset the second factor?"
        confirmLabel="Reset second factor"
        message={
          <>
            Do this if <strong>{account?.username}</strong> has lost their device. Check first that it is
            really them who is asking. They are signed out everywhere, their API keys are deleted, and
            they can sign in with only their password until they set it up again.
          </>
        }
      />
    </>
  );
}
