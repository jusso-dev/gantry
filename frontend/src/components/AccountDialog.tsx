import { useMemo, useState } from 'react';
import { userApi } from '../api/client';
import type { User } from '../api/types';
import { useToast } from '../context/ToastContext';
import { classificationChoices } from '../lib/classification';
import { useAuth } from '../context/AuthContext';
import { ADMIN_ROLE, TRANSFER_ROLES, hasRole, passwordRule } from '../lib/roles';
import { CheckField, Field } from './Field';
import { SecretInput } from './SecretInput';
import { ConfirmModal, Modal } from './Modal';

const BASE_ROLES = ['submission_create', 'submission_view'];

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
  const [asking, setAsking] = useState<'reset' | 'save' | null>(null);
  const [mfaEnabled, setMfaEnabled] = useState(account?.mfa_enabled ?? false);

  // Clearances with caveats or groups cannot be chosen here, but must not be lost either.
  const clearances = options.includes(clearance) ? options : [clearance, ...options];
  const signsOut =
    account !== null &&
    (password !== '' ||
      !isActive ||
      (account.is_admin && !isAdmin) ||
      TRANSFER_ROLES.some(
        ({ role }) => hasRole(account.roles, role) && !hasRole(roles, role)
      ) ||
      (clearance !== account.classification &&
        (!options.includes(account.classification) ||
          options.indexOf(clearance) < options.indexOf(account.classification))));

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!account && (!username.trim() || !password)) {
      toast.error('Username and password are required.');
    } else if (signsOut) {
      setAsking('save');
    } else {
      void save();
    }
  };

  const save = async () => {
    const target = account?.username ?? username.trim();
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
      setAsking(null);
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
      setAsking(null);
    }
  };

  return (
    <>
      <Modal
        open
        onClose={onClose}
        title={account ? `Edit ${account.username}` : 'Create user'}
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
        <form id="account-form" onSubmit={submit} className="space-y-4">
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
                label="Clearance"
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
                <p className="text-[11px] text-[var(--color-muted)]">
                  Without any of these, they are an analyst: they can submit files and see what their
                  clearance allows.
                </p>
                <CheckField
                  label="Administrator"
                  hint="Can change every setting and account, and review transfers."
                  checked={isAdmin}
                  onChange={setIsAdmin}
                />
                {TRANSFER_ROLES.map(({ role, label, hint }) => (
                  <CheckField
                    key={role}
                    label={label}
                    hint={hint}
                    checked={hasRole(roles, role)}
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
                    hint={
                      (account ? 'Leave this empty to keep the password they have. ' : '') +
                      passwordRule(me?.ism_password_policy)
                    }
                  >
                    <SecretInput
                      name="password"
                      required={!account}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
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
                        onClick={() => setAsking('reset')}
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

            </>
          )}
        </form>
      </Modal>

      <ConfirmModal
        open={asking === 'save'}
        onClose={() => setAsking(null)}
        onConfirm={save}
        busy={saving}
        title={`Save and sign ${account?.username} out?`}
        confirmLabel="Save and sign out"
        message={
          <>
            They are signed out everywhere, their API keys are deleted, their share links stop working, and
            workflows that they made are turned off. This cannot be undone.
          </>
        }
      />

      <ConfirmModal
        open={asking === 'reset'}
        onClose={() => setAsking(null)}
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
