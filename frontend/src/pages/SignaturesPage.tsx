import { useCallback, useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Crosshair, Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { signatureApi } from '../api/client';
import type { Signature, SignatureStatus } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import type { RuleHandover, SignatureDraft } from '../lib/huntDraft';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ConfirmModal, Modal } from '../components/Modal';
import { Field } from '../components/Field';

const STATUS_CYCLE: Record<SignatureStatus, SignatureStatus> = {
  DEPLOYED: 'NOISY',
  NOISY: 'DISABLED',
  DISABLED: 'DEPLOYED',
};

function sigStatusClass(status: SignatureStatus): string {
  switch (status) {
    case 'DEPLOYED':
      return 'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] border-[var(--verdict-safe-rule)]';
    case 'NOISY':
      return 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] border-[var(--verdict-suspicious-rule)]';
    case 'DISABLED':
      return 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] border-[var(--verdict-critical-rule)]';
  }
}

const DEFAULT_YARA = `rule Custom_Suspicious_Rule {
    meta:
        description = "Detects suspicious payload pattern"
        author = "analyst"
    strings:
        $a = "suspicious_marker" ascii wide nocase
    condition:
        $a
}`;

export function SignaturesPage() {
  const toast = useToast();
  const [items, setItems] = useState<Signature[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  // Creating, editing, re-statusing and deleting signatures are admin-only on the server.
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [source, setSource] = useState('custom');
  const [status, setStatus] = useState<SignatureStatus>('DEPLOYED');
  const [description, setDescription] = useState('');
  const [data, setData] = useState(DEFAULT_YARA);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Signature | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await signatureApi.list({ query: query || undefined, rows: 100 });
      setItems(res.items ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load signatures');
    } finally {
      setLoading(false);
    }
  }, [query, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const openCreate = () => {
    setEditId(null);
    setName('');
    setSource('custom');
    setStatus('DEPLOYED');
    setDescription('');
    setData(DEFAULT_YARA);
    setModalOpen(true);
  };

  // Rules can be tried on stored files before they are saved, and nothing typed here gets lost.
  const navigate = useNavigate();
  const fromHunt = useLocation().state as RuleHandover | null;
  useEffect(() => {
    if (!fromHunt?.signature || !isAdmin) return;
    const { rule, signature } = fromHunt;
    setEditId(signature.id);
    setName(signature.name);
    setSource(signature.source);
    setStatus(signature.status);
    setDescription(signature.description);
    setData(rule);
    setModalOpen(true);
    navigate('.', { replace: true });
  }, [fromHunt, isAdmin, navigate]);
  const hunt = (rule: string, signature: SignatureDraft) =>
    navigate('/hunt', { state: { rule, signature } satisfies RuleHandover });

  const openEdit = (sig: Signature) => {
    setEditId(sig.id);
    setName(sig.name);
    setSource(sig.source || 'custom');
    setStatus(sig.status || 'DEPLOYED');
    setDescription(sig.description || '');
    setData(sig.data || '');
    setModalOpen(true);
  };

  const handleSave = async () => {
    if (!name.trim() || !data.trim()) {
      toast.error('Rule name and YARA body are required.');
      return;
    }
    setSaving(true);
    try {
      const payload: Partial<Signature> = {
        name: name.trim(),
        source: source.trim() || 'custom',
        sig_type: 'yara',
        type: 'yara',
        status,
        description: description.trim(),
        data,
      };
      if (editId) {
        await signatureApi.update(editId, payload);
        toast.success(`Updated signature ${name}`);
      } else {
        await signatureApi.create(payload);
        toast.success(`Created signature ${name}`);
      }
      setModalOpen(false);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save signature');
    } finally {
      setSaving(false);
    }
  };

  const handleCycleStatus = async (sig: Signature) => {
    const next = STATUS_CYCLE[sig.status] ?? 'DEPLOYED';
    try {
      await signatureApi.changeStatus(sig.id, next);
      setItems((prev) => prev.map((s) => (s.id === sig.id ? { ...s, status: next } : s)));
      toast.success(`${sig.name} -> ${next}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to change status');
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await signatureApi.delete(deleteTarget.id);
      toast.success(`Deleted ${deleteTarget.name}`);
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
            YARA signatures
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Manage detection rules, deployment status, and custom YARA.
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
          {isAdmin && (
            <button
              type="button"
              onClick={openCreate}
              className="g-btn-primary"
            >
              <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              New signature
            </button>
          )}
        </div>
      </div>

      <div className="g-surface p-2.5">
        <div className="relative max-w-md">
          <Search
            className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
            strokeWidth={1.75}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter signatures"
            placeholder="Filter signatures by name, source, status…"
            className="g-input pl-9!"
          />
        </div>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Rule name</th>
                <th className="px-4 py-2.5 font-medium">Source</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium text-right">Hits</th>
                <th className="px-4 py-2.5 font-medium text-right">Modified</th>
                {isAdmin && <th className="px-4 py-2.5 font-medium text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {items.map((sig) => (
                <tr key={sig.id} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    {isAdmin ? (
                      <button
                        type="button"
                        onClick={() => void handleCycleStatus(sig)}
                        title="Click to cycle DEPLOYED -> NOISY -> DISABLED"
                        className={`px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold cursor-pointer transition-opacity duration-[140ms] hover:opacity-80 ${sigStatusClass(sig.status)}`}
                      >
                        {sig.status}
                      </button>
                    ) : (
                      <span
                        className={`px-2 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold ${sigStatusClass(sig.status)}`}
                      >
                        {sig.status}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="font-semibold text-[var(--color-ink)]">
                      {sig.name}
                    </div>
                    {sig.description && (
                      <div className="text-[11px] text-[var(--color-muted)] truncate max-w-[260px] xl:max-w-sm 2xl:max-w-md mt-0.5">
                        {sig.description}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                    {sig.source}
                  </td>
                  <td className="px-4 py-2.5 align-middle uppercase text-[11px] text-[var(--color-muted)] whitespace-nowrap">
                    {sig.sig_type || sig.type || 'yara'}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                    {(sig.stats?.count ?? 0).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                    {formatRelativeTime(sig.last_modified)}
                  </td>
                  {isAdmin && (
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() =>
                          hunt(sig.data, {
                            id: sig.id,
                            name: sig.name,
                            source: sig.source || 'custom',
                            status: sig.status || 'DEPLOYED',
                            description: sig.description || '',
                          })
                        }
                        className="g-btn-ghost h-7! w-7! p-0!"
                        title="Try on stored files"
                        aria-label={`Try ${sig.name} on stored files`}
                      >
                        <Crosshair className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                      <button
                        type="button"
                        onClick={() => openEdit(sig)}
                        className="g-btn-ghost h-7! w-7! p-0!"
                        title="Edit YARA rule"
                        aria-label={`Edit ${sig.name}`}
                      >
                        <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(sig)}
                        className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                        title="Delete signature"
                        aria-label={`Delete ${sig.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    </div>
                  </td>
                  )}
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td
                    colSpan={isAdmin ? 7 : 6}
                    className="px-4 py-12 text-center text-[var(--color-muted)]"
                  >
                    {isAdmin
                      ? 'No signatures found. Click \u201cNew signature\u201d to add a YARA rule.'
                      : 'No signatures found.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create / Edit YARA Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editId ? 'Edit YARA Signature' : 'Create YARA Signature'}
        maxWidth="max-w-2xl"
        footer={
          <>
            <button
              type="button"
              disabled={!data.trim()}
              onClick={() => hunt(data, { id: editId, name, source, status, description })}
              className="g-btn-ghost mr-auto"
            >
              Try on stored files
            </button>
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="g-btn-primary"
            >
              {saving ? 'Saving…' : 'Save signature'}
            </button>
          </>
        }
      >
        <div className="space-y-3.5 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <Field label="Rule Name">
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Custom_Suspicious_Rule"
                className="g-input"
              />
            </Field>
            <Field label="Source">
              <input
                type="text"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="g-input"
              />
            </Field>
            <Field label="Status">
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as SignatureStatus)}
                className="g-input"
              >
                <option value="DEPLOYED">DEPLOYED</option>
                <option value="NOISY">NOISY</option>
                <option value="DISABLED">DISABLED</option>
              </select>
            </Field>
          </div>

          <Field label="Description">
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short explanation of what this rule detects"
              className="g-input"
            />
          </Field>

          <Field label="YARA Rule Definition">
            <textarea
              rows={12}
              value={data}
              onChange={(e) => setData(e.target.value)}
              spellCheck={false}
              className="g-textarea font-mono text-xs leading-5 text-[var(--color-ink)]"
            />
          </Field>
        </div>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title="Delete YARA Signature"
        confirmLabel={deleting ? 'Deleting…' : 'Delete signature'}
        busy={deleting}
        message={
          <>
            Permanently delete signature{' '}
            <span className="font-semibold text-[var(--color-ink)]">{deleteTarget?.name}</span>?
          </>
        }
      />
    </div>
  );
}
