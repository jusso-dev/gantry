import { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { Tabs } from '../components/Tabs';
import { userApi } from '../api/client';
import type { User } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import { rolesInWords } from '../lib/roles';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { AccountDialog } from '../components/AccountDialog';
import { ConfirmModal } from '../components/Modal';
import { SingleSignOn } from '../components/SingleSignOn';
import { useUrlValue } from '../hooks/useUrlValue';

export function UsersPage() {
  const { user: currentUser } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useUrlValue('tab', 'accounts');
  const isAboutSignOn = tab === 'sign-on';

  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);

  // The account being edited, or `null` for a new one.
  const [editing, setEditing] = useState<{ account: User | null } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await userApi.list();
      setUsers(res.items ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load users');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const requestDelete = (uname: string) => {
    if (uname === currentUser?.username) {
      toast.error('You cannot delete your own account.');
      return;
    }
    setDeleteTarget(uname);
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await userApi.delete(deleteTarget);
      toast.success(`Deleted user ${deleteTarget}`);
      setDeleteTarget(null);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            Users
          </h1>
          {currentUser?.second_factor_missing && (
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Sign in with a second factor to change accounts.
            </p>
          )}
        </div>
        {!isAboutSignOn && (
          <button
            type="button"
            disabled={currentUser?.second_factor_missing}
            onClick={() => setEditing({ account: null })}
            className="g-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Create user
          </button>
        )}
      </div>

      <Tabs
        label="Users"
        tabs={[
          { id: 'accounts', label: 'Accounts' },
          { id: 'sign-on', label: 'Single sign-on' },
        ]}
        selected={isAboutSignOn ? 'sign-on' : 'accounts'}
        onSelect={setTab}
      />

      {isAboutSignOn ? (
        <SingleSignOn />
      ) : (
      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Username</th>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Clearance</th>
                <th className="px-4 py-2.5 font-medium">Roles</th>
                <th className="px-4 py-2.5 font-medium">Signs in with</th>
                <th className="px-4 py-2.5 font-medium text-right">Last sign-in</th>
                <th className="px-4 py-2.5">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {users.map((u) => (
                <tr key={u.username} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-semibold text-[var(--color-ink)] whitespace-nowrap">
                    {u.username}
                    {!u.is_active && (
                      <span className="ml-3 font-normal text-[var(--verdict-critical)]">Disabled</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="text-[var(--color-ink)]">{u.name}</div>
                    {u.email && <div className="text-[11px] text-[var(--color-muted)]">{u.email}</div>}
                  </td>
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    <ClassificationBadge classification={u.classification} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)]" title={(u.roles ?? []).join(', ')}>
                    {rolesInWords(u)}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                    {u.single_sign_on ? 'Single sign-on' : u.mfa_enabled ? 'Password and code' : 'Password only'}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                    {u.last_login ? formatRelativeTime(u.last_login) : 'Never'}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={currentUser?.second_factor_missing}
                      onClick={() => setEditing({ account: u })}
                      className="g-btn-ghost h-7! w-7! p-0!"
                      title="Edit user"
                      aria-label={`Edit ${u.username}`}
                    >
                      <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                    </button>
                    <button
                      type="button"
                      disabled={u.username === currentUser?.username || currentUser?.second_factor_missing}
                      onClick={() => requestDelete(u.username)}
                      className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                      title="Delete user"
                      aria-label={`Delete ${u.username}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && users.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-[var(--color-muted)]">
                    There are no accounts.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      )}

      {editing && (
        <AccountDialog
          key={editing.account?.username ?? ''}
          account={editing.account}
          onClose={() => setEditing(null)}
          onSaved={() => void load()}
        />
      )}

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title="Delete this user?"
        confirmLabel={deleting ? 'Deleting…' : 'Delete user'}
        busy={deleting}
        message={
          <>
            <strong>{deleteTarget}</strong> is signed out, and their API keys stop working. This cannot be undone.
          </>
        }
      />
    </div>
  );
}
