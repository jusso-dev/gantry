import { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { workflowApi } from '../api/client';
import type { AlertPriority, AlertStatus, Workflow } from '../api/types';
import { formatRelativeTime, inWords } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ConfirmModal, Modal } from '../components/Modal';
import { Field } from '../components/Field';

export function WorkflowsPage() {
  const toast = useToast();
  // Creating, editing, deleting and running workflows are admin-only on the server.
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const [items, setItems] = useState<Workflow[]>([]);
  const [loading, setLoading] = useState(true);
  const [runningId, setRunningId] = useState<string | null>(null);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [query, setQuery] = useState('');
  const [labelsInput, setLabelsInput] = useState('');
  const [priority, setPriority] = useState<AlertPriority | ''>('');
  const [status, setStatus] = useState<AlertStatus | ''>('');
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Workflow | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await workflowApi.list();
      setItems(res.items ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load workflows');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const openCreate = () => {
    setEditId(null);
    setName('');
    setQuery('score:>=500');
    setLabelsInput('TRIAGED');
    setPriority('HIGH');
    setStatus('MALICIOUS');
    setEnabled(true);
    setModalOpen(true);
  };

  const openEdit = (wf: Workflow) => {
    setEditId(wf.workflow_id || wf.id || null);
    setName(wf.name);
    setQuery(wf.query);
    setLabelsInput((wf.labels ?? []).join(', '));
    setPriority(wf.priority || '');
    setStatus(wf.status || '');
    setEnabled(wf.enabled ?? true);
    setModalOpen(true);
  };

  const handleSave = async () => {
    if (!name.trim() || !query.trim()) {
      toast.error('Workflow name and query are required.');
      return;
    }
    const labels = labelsInput
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);

    const payload: Partial<Workflow> = {
      name: name.trim(),
      query: query.trim(),
      labels,
      // Empty clears it. `null` would keep the old one.
      priority: priority || '',
      status: status || '',
      enabled,
    };

    setSaving(true);
    try {
      if (editId) {
        await workflowApi.update(editId, payload);
        toast.success(`Updated workflow "${name}"`);
      } else {
        await workflowApi.create(payload);
        toast.success(`Created workflow "${name}"`);
      }
      setModalOpen(false);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save workflow');
    } finally {
      setSaving(false);
    }
  };

  const handleRunRetroactive = async (wf: Workflow) => {
    const id = wf.workflow_id || wf.id || '';
    setRunningId(id);
    try {
      const res = await workflowApi.run(id);
      toast.success(
        `Workflow "${wf.name}" ran retroactively: ${res.matched} matched, ${res.updated} updated`
      );
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Retroactive run failed');
    } finally {
      setRunningId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    const id = deleteTarget.workflow_id || deleteTarget.id || '';
    setDeleting(true);
    try {
      await workflowApi.delete(id);
      toast.success(`Deleted workflow "${deleteTarget.name}"`);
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
            Workflows
          </h1>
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
              Create workflow
            </button>
          )}
        </div>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">What it does</th>
                <th className="px-4 py-2.5 font-medium text-right">Hits</th>
                <th className="px-4 py-2.5 font-medium text-right">Last seen</th>
                {isAdmin && (
                  <th className="px-4 py-2.5">
                    <span className="sr-only">Actions</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {items.map((wf) => {
                const id = wf.workflow_id || wf.id || wf.name;
                return (
                  <tr key={id} className="g-row-hover">
                    <td className="px-4 py-3 align-middle max-w-md">
                      <div className="font-medium text-[var(--color-ink)]">
                        {wf.name}
                        {!wf.enabled && (
                          <span className="ml-3 font-normal text-[var(--verdict-suspicious)]">Paused</span>
                        )}
                      </div>
                      <code className="text-[11px] font-mono text-[var(--color-muted)] break-all">
                        {wf.query}
                      </code>
                    </td>
                    <td className="px-4 py-3 align-middle text-[var(--color-ink-2)]">
                      {[
                        wf.priority && `Priority ${inWords(wf.priority)}`,
                        wf.status && `Status ${inWords(wf.status)}`,
                        wf.labels?.length && `Labels ${wf.labels.join(', ')}`,
                      ]
                        .filter(Boolean)
                        .map((action) => (
                          <div key={String(action)}>{action}</div>
                        ))}
                    </td>
                    <td className="px-4 py-3 align-middle text-right tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                      {(wf.hit_count ?? 0).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                      {formatRelativeTime(wf.last_seen)}
                    </td>
                    {isAdmin && (
                    <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={runningId === id}
                          onClick={() => void handleRunRetroactive(wf)}
                          className="g-btn-secondary h-7! px-2.5! text-[11px]!"
                        >
                          {runningId === id ? 'Running…' : 'Run on existing alerts'}
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(wf)}
                          className="g-btn-ghost h-7! w-7! p-0!"
                          title="Edit workflow"
                          aria-label={`Edit ${wf.name}`}
                        >
                          <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(wf)}
                          className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                          title="Delete workflow"
                          aria-label={`Delete ${wf.name}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                        </button>
                      </div>
                    </td>
                    )}
                  </tr>
                );
              })}
              {!loading && items.length === 0 && (
                <tr>
                  <td
                    colSpan={isAdmin ? 5 : 4}
                    className="px-4 py-12 text-center text-[var(--color-muted)]"
                  >
                    A workflow sets the status, priority, or labels of new alerts that match a query.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editId ? 'Edit Triage Workflow' : 'Create Triage Workflow'}
        footer={
          <>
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
              {saving ? 'Saving…' : 'Save workflow'}
            </button>
          </>
        }
      >
        <div className="space-y-3.5 text-xs">
          <Field label="Workflow Name">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Auto-escalate Ransomware"
              className="g-input"
            />
          </Field>
          <Field label="Match Query (Lucene)">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="score:>=800 AND yara:ransom*"
              className="g-input font-mono"
            />
          </Field>
          <Field label="Labels to Apply (comma-separated)">
            <input
              type="text"
              value={labelsInput}
              onChange={(e) => setLabelsInput(e.target.value)}
              placeholder="RANSOMWARE, ESCALATED"
              className="g-input"
            />
          </Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Set Priority">
              <select
                value={priority}
                onChange={(e) => setPriority(e.target.value as AlertPriority | '')}
                className="g-input"
              >
                <option value="">No change</option>
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </Field>
            <Field label="Set Status">
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as AlertStatus | '')}
                className="g-input"
              >
                <option value="">No change</option>
                <option value="ASSESS">ASSESS</option>
                <option value="TRIAGED">TRIAGED</option>
                <option value="MALICIOUS">MALICIOUS</option>
                <option value="NON-MALICIOUS">NON-MALICIOUS</option>
              </select>
            </Field>
          </div>
          <label className="inline-flex items-center gap-2 cursor-pointer pt-1 text-[var(--color-ink-2)]">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="accent-[var(--color-accent)] cursor-pointer"
            />
            <span>Workflow enabled for incoming alerts</span>
          </label>
        </div>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title="Delete Triage Workflow"
        confirmLabel={deleting ? 'Deleting…' : 'Delete workflow'}
        busy={deleting}
        message={
          <>
            Permanently delete workflow{' '}
            <span className="font-semibold text-[var(--color-ink)]">{deleteTarget?.name}</span>?
          </>
        }
      />
    </div>
  );
}
