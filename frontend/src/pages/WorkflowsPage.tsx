import { useCallback, useEffect, useState } from 'react';
import { Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { workflowApi } from '../api/client';
import type { AlertPriority, AlertStatus, Workflow } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

export function WorkflowsPage() {
  const toast = useToast();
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
      priority: priority || null,
      status: status || null,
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

  const handleDelete = async (wf: Workflow) => {
    const id = wf.workflow_id || wf.id || '';
    if (!window.confirm(`Delete workflow "${wf.name}"?`)) return;
    try {
      await workflowApi.delete(id);
      toast.success(`Deleted workflow "${wf.name}"`);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Alert Triage Workflows
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Automated alert labeling, prioritization, and status rules — with one-click retroactive execution.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={openCreate}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
          >
            <Plus className="w-3.5 h-3.5" /> New Workflow
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">Name & Query</th>
                <th className="px-4 py-3">Actions Applied</th>
                <th className="px-4 py-3">Enabled</th>
                <th className="px-4 py-3">Hits</th>
                <th className="px-4 py-3">Last Seen</th>
                <th className="px-4 py-3 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {items.map((wf) => {
                const id = wf.workflow_id || wf.id || wf.name;
                return (
                  <tr key={id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-3 max-w-md">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {wf.name}
                      </div>
                      <code className="text-[11px] font-mono text-sky-600 dark:text-sky-400 break-all">
                        {wf.query}
                      </code>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {wf.priority && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-700 dark:text-amber-300 font-mono text-[10px]">
                            P:{wf.priority}
                          </span>
                        )}
                        {wf.status && (
                          <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-700 dark:text-purple-300 font-mono text-[10px]">
                            S:{wf.status}
                          </span>
                        )}
                        {(wf.labels ?? []).map((l) => (
                          <span
                            key={l}
                            className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-700 dark:text-sky-300 font-mono text-[10px]"
                          >
                            {l}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                          wf.enabled
                            ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                        }`}
                      >
                        {wf.enabled ? 'Active' : 'Paused'}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono">{wf.hit_count ?? 0}</td>
                    <td className="px-4 py-3 text-slate-500">{formatRelativeTime(wf.last_seen)}</td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        disabled={runningId === id}
                        onClick={() => void handleRunRetroactive(wf)}
                        title="Run Retroactively against existing alerts"
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-[11px] font-medium hover:bg-sky-500/20 mr-1 disabled:opacity-50"
                      >
                        <Play className="w-3 h-3" />
                        {runningId === id ? 'Running…' : 'Run Retroactively'}
                      </button>
                      <button
                        type="button"
                        onClick={() => openEdit(wf)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-sky-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Pencil className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(wf)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-slate-500">
                    No triage workflows configured.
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
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold disabled:opacity-50"
            >
              {saving ? 'Saving…' : 'Save Workflow'}
            </button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Workflow Name
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Auto-escalate Ransomware"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Match Query (Lucene)
            </label>
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="score:>=800 AND yara:ransom*"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Labels to Apply (comma-separated)
            </label>
            <input
              type="text"
              value={labelsInput}
              onChange={(e) => setLabelsInput(e.target.value)}
              placeholder="RANSOMWARE, ESCALATED"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Set Priority
              </label>
              <select
                value={priority}
                onChange={(e) => setPriority(e.target.value as AlertPriority | '')}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              >
                <option value="">No change</option>
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Set Status
              </label>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as AlertStatus | '')}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              >
                <option value="">No change</option>
                <option value="ASSESS">ASSESS</option>
                <option value="TRIAGED">TRIAGED</option>
                <option value="MALICIOUS">MALICIOUS</option>
                <option value="NON-MALICIOUS">NON-MALICIOUS</option>
              </select>
            </div>
          </div>
          <label className="inline-flex items-center gap-2 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="rounded border-slate-400"
            />
            <span>Workflow enabled for incoming alerts</span>
          </label>
        </div>
      </Modal>
    </div>
  );
}
