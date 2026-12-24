import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import { userApi } from '../api/client';
import type { User } from '../api/types';
import { TLP_OPTIONS } from '../lib/classification';
import { formatRelativeTime } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { ConfirmModal, Modal } from '../components/Modal';

// Role names the backend understands (see gantry-models ROLE_* constants and the seeded admin).
const ADMIN_ROLE = 'administration';
const BASE_USER_ROLES = ['submission_create', 'submission_view'];

export function UsersPage() {
  const { user: currentUser } = useAuth();
  const toast = useToast();

  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);

  const defaultClassification =
    currentUser?.classification_definition?.unrestricted &&
    (TLP_OPTIONS as readonly string[]).includes(currentUser.classification_definition.unrestricted)
      ? currentUser.classification_definition.unrestricted
      : 'TLP:CLEAR';

  // Create user modal
  const [modalOpen, setModalOpen] = useState(false);
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [password, setPassword] = useState('');
  const [classification, setClassification] = useState<string>(defaultClassification);
  const [isAdmin, setIsAdmin] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const resetCreateForm = useCallback(() => {
    setUsername('');
    setName('');
    setEmail('');
    setMustChange(true);
    setPassword('');
    setClassification(defaultClassification);
    setIsAdmin(false);
  }, [defaultClassification]);

  const openCreateModal = () => {
    resetCreateForm();
    setModalOpen(true);
  };

  const closeCreateModal = () => {
    setModalOpen(false);
    resetCreateForm();
  };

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

  const handleCreate = async () => {
    if (!username.trim() || !password) {
      toast.error('Username and password are required.');
      return;
    }
    setSaving(true);
    try {
      await userApi.save(username.trim(), {
        username: username.trim(),
        name: name.trim() || username.trim(),
        email: email.trim(),
        password,
        classification,
        is_admin: isAdmin,
        is_active: true,
        roles: isAdmin ? [ADMIN_ROLE, ...BASE_USER_ROLES] : [...BASE_USER_ROLES],
        // Never overwrite an existing account from the create form; the server returns 409.
        must_change_password: mustChange,
        create_only: true,
      });
      toast.success(`Created user ${username.trim()}`);
      closeCreateModal();
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to create user');
    } finally {
      setSaving(false);
    }
  };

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
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Manage operator accounts, roles, and TLP clearance levels.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            className="g-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
            Refresh
          </button>
          <button
            type="button"
            onClick={openCreateModal}
            className="g-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Create user
          </button>
        </div>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Username</th>
                <th className="px-4 py-2.5 font-medium">Name & email</th>
                <th className="px-4 py-2.5 font-medium">Clearance</th>
                <th className="px-4 py-2.5 font-medium">Roles</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium text-right">Last login</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {users.map((u) => (
                <tr key={u.username} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-semibold text-[var(--color-ink)] whitespace-nowrap">
                    {u.username}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="font-medium text-[var(--color-ink)]">{u.name}</div>
                    <div className="text-[11px] text-[var(--color-muted)]">{u.email || '—'}</div>
                  </td>
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    <ClassificationBadge classification={u.classification} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="flex flex-wrap gap-1">
                      {u.is_admin && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-accent)] bg-[var(--color-accent-soft)] text-[var(--color-accent)] text-[10px] font-semibold">
                          <Shield className="w-2.5 h-2.5" strokeWidth={1.75} />
                          admin
                        </span>
                      )}
                      {(u.roles ?? [])
                        .filter((r) => r !== ADMIN_ROLE && r !== 'admin')
                        .map((r) => (
                          <span
                            key={r}
                            className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] text-[10px] font-medium"
                          >
                            {r}
                          </span>
                        ))}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${
                        u.is_active
                          ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                          : 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          u.is_active ? 'bg-[var(--verdict-safe)]' : 'bg-[var(--verdict-critical)]'
                        }`}
                      />
                      {u.is_active ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                    {formatRelativeTime(u.last_login || u.created)}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={u.username === currentUser?.username}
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
                    No operator accounts found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal
        open={modalOpen}
        onClose={closeCreateModal}
        title="Create Operator Account"
        footer={
          <>
            <button
              type="button"
              onClick={closeCreateModal}
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleCreate()}
              className="g-btn-primary"
            >
              {saving ? 'Creating…' : 'Create user'}
            </button>
          </>
        }
      >
        <div className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-[var(--color-ink-2)] mb-1">Username</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="jdoe"
                className="g-input"
              />
            </div>
            <div>
              <label className="block font-medium text-[var(--color-ink-2)] mb-1">Full Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Jane Doe"
                className="g-input"
              />
            </div>
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">Email</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@example.org"
              className="g-input"
            />
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Initial Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="g-input"
            />
          </div>
          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Max Classification
            </label>
            <select
              value={classification}
              onChange={(e) => setClassification(e.target.value)}
              className="g-input"
            >
              {TLP_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>
          <label className="inline-flex items-center gap-2 cursor-pointer pt-1 text-[var(--color-ink-2)]">
            <input
              type="checkbox"
              checked={isAdmin}
              onChange={(e) => setIsAdmin(e.target.checked)}
              className="accent-[var(--color-accent)] cursor-pointer"
            />
            <span>Grant Administrator privileges</span>
          <label className="flex items-center gap-2 cursor-pointer text-[var(--color-ink-2)]">
            <input
              type="checkbox"
              checked={mustChange}
              onChange={(e) => setMustChange(e.target.checked)}
              className="accent-[var(--color-accent)] cursor-pointer"
            />
            <span>Ask for a new password at first sign-in</span>
          </label>
          </label>
        </div>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title="Delete Operator Account"
        confirmLabel={deleting ? 'Deleting…' : 'Delete user'}
        busy={deleting}
        message={
          <>
            Permanently delete operator account{' '}
            <span className="font-semibold text-[var(--color-ink)]">{deleteTarget}</span> and
            revoke all active sessions and API keys?
          </>
        }
      />
    </div>
  );
}
