import { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, RefreshCw, Search, Trash2 } from 'lucide-react';
import { signatureApi } from '../api/client';
import type { Signature, SignatureStatus } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

const STATUS_CYCLE: Record<SignatureStatus, SignatureStatus> = {
  DEPLOYED: 'NOISY',
  NOISY: 'DISABLED',
  DISABLED: 'DEPLOYED',
};

function sigStatusClass(status: SignatureStatus): string {
  switch (status) {
    case 'DEPLOYED':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    case 'NOISY':
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30';
    case 'DISABLED':
      return 'bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30';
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

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [source, setSource] = useState('custom');
  const [status, setStatus] = useState<SignatureStatus>('DEPLOYED');
  const [description, setDescription] = useState('');
  const [data, setData] = useState(DEFAULT_YARA);
  const [saving, setSaving] = useState(false);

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

  const handleDelete = async (sig: Signature) => {
    if (!window.confirm(`Delete signature "${sig.name}"?`)) return;
    try {
      await signatureApi.delete(sig.id);
      toast.success(`Deleted ${sig.name}`);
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
            YARA Signatures
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Manage detection rules, toggle deployment state in 1 click, and author custom YARA rules.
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
            <Plus className="w-3.5 h-3.5" /> New Signature
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3">
        <div className="relative max-w-md">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter signatures by name, source, status…"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">Status (click to toggle)</th>
                <th className="px-4 py-3">Rule Name</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Hits</th>
                <th className="px-4 py-3">Modified</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {items.map((sig) => (
                <tr key={sig.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => void handleCycleStatus(sig)}
                      title="Click to cycle DEPLOYED -> NOISY -> DISABLED"
                      className={`px-2 py-0.5 rounded border font-mono text-[10px] font-semibold transition-opacity hover:opacity-80 ${sigStatusClass(sig.status)}`}
                    >
                      {sig.status}
                    </button>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {sig.name}
                    </div>
                    {sig.description && (
                      <div className="text-[11px] text-slate-500 truncate max-w-md">
                        {sig.description}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {sig.source}
                  </td>
                  <td className="px-4 py-2.5 font-mono uppercase text-[11px] text-slate-500">
                    {sig.sig_type || sig.type || 'yara'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {sig.stats?.count ?? 0}
                  </td>
                  <td className="px-4 py-2.5 text-slate-500">
                    {formatRelativeTime(sig.last_modified)}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => openEdit(sig)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-sky-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                      title="Edit YARA rule"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDelete(sig)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40"
                      title="Delete signature"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-slate-500">
                    No signatures found. Click "New Signature" to add a YARA rule.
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
              {saving ? 'Saving…' : 'Save Signature'}
            </button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Rule Name
              </label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Custom_Suspicious_Rule"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Source
              </label>
              <input
                type="text"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Status
              </label>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as SignatureStatus)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              >
                <option value="DEPLOYED">DEPLOYED</option>
                <option value="NOISY">NOISY</option>
                <option value="DISABLED">DISABLED</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Description
            </label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Short explanation of what this rule detects"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
          </div>

          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              YARA Rule Definition
            </label>
            <textarea
              rows={12}
              value={data}
              onChange={(e) => setData(e.target.value)}
              spellCheck={false}
              className="w-full px-3 py-2.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-emerald-300 font-mono text-xs leading-5 focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
