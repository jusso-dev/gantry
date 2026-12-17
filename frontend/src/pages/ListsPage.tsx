import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Search, ShieldBan, ShieldCheck, Trash2 } from 'lucide-react';
import { listApi } from '../api/client';
import type { ListEntry } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { Modal } from '../components/Modal';

export function ListsPage({ kind }: { kind: 'badlist' | 'safelist' }) {
  const toast = useToast();
  const isBadlist = kind === 'badlist';
  const title = isBadlist ? 'Badlist' : 'Safelist';

  const [items, setItems] = useState<ListEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');

  // Add entry modal
  const [modalOpen, setModalOpen] = useState(false);
  const [entryType, setEntryType] = useState<'file' | 'tag'>('file');
  const [hashValue, setHashValue] = useState('');
  const [tagType, setTagType] = useState('network.static.domain');
  const [tagValue, setTagValue] = useState('');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await listApi.list(kind, { rows: 100 });
      setItems(res.items ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to load ${kind}`);
    } finally {
      setLoading(false);
    }
  }, [kind, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleToggle = async (entry: ListEntry) => {
    const next = !entry.enabled;
    try {
      await listApi.setEnabled(kind, entry.id, next);
      setItems((prev) => prev.map((e) => (e.id === entry.id ? { ...e, enabled: next } : e)));
      toast.success(`Entry ${next ? 'enabled' : 'disabled'}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to update entry');
    }
  };

  const handleDelete = async (entry: ListEntry) => {
    if (!window.confirm(`Remove entry ${entry.id} from ${title}?`)) return;
    try {
      await listApi.delete(kind, entry.id);
      toast.success(`Removed entry from ${title}`);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const handleAdd = async () => {
    if (entryType === 'file' && !hashValue.trim()) {
      toast.error('Enter a SHA256, SHA1, or MD5 hash.');
      return;
    }
    if (entryType === 'tag' && (!tagType.trim() || !tagValue.trim())) {
      toast.error('Enter both tag type and tag value.');
      return;
    }

    const body: Record<string, unknown> = {
      entry_type: entryType,
      type: entryType,
      enabled: true,
      sources: [
        {
          name: 'analyst',
          type: 'user',
          reason: [reason.trim() || `Added manually to ${kind}`],
        },
      ],
    };

    if (entryType === 'file') {
      const h = hashValue.trim().toLowerCase();
      if (h.length === 64) body.hashes = { sha256: h };
      else if (h.length === 40) body.hashes = { sha1: h };
      else if (h.length === 32) body.hashes = { md5: h };
      else body.hashes = { sha256: h };
    } else {
      body.tag = { type: tagType.trim(), value: tagValue.trim() };
    }

    setSaving(true);
    try {
      await listApi.add(kind, body);
      toast.success(`Added entry to ${title}`);
      setModalOpen(false);
      setHashValue('');
      setTagValue('');
      setReason('');
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Failed to add to ${kind}`);
    } finally {
      setSaving(false);
    }
  };

  const filtered = items.filter((e) => {
    if (!filter.trim()) return true;
    const q = filter.toLowerCase();
    return (
      e.id.toLowerCase().includes(q) ||
      (e.hashes?.sha256 || '').toLowerCase().includes(q) ||
      (e.tag?.type || '').toLowerCase().includes(q) ||
      (e.tag?.value || '').toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          {isBadlist ? (
            <ShieldBan className="w-6 h-6 text-red-500" />
          ) : (
            <ShieldCheck className="w-6 h-6 text-emerald-500" />
          )}
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
              {title}
            </h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {isBadlist
                ? 'Known-malicious hashes and IOC tags that trigger immediate malicious verdicts.'
                : 'Known-benign hashes and IOC tags that suppress false positives and short-circuit scans.'}
            </p>
          </div>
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
            onClick={() => setModalOpen(true)}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-white text-xs font-semibold ${
              isBadlist ? 'bg-red-600 hover:bg-red-500' : 'bg-emerald-600 hover:bg-emerald-500'
            }`}
          >
            <Plus className="w-3.5 h-3.5" /> Add Entry
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3">
        <div className="relative max-w-md">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter by hash, tag type, or value…"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">Enabled</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Indicator (Hash / Tag)</th>
                <th className="px-4 py-3">Sources & Reason</th>
                <th className="px-4 py-3">Added</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {filtered.map((entry) => {
                const kindType = entry.entry_type || entry.type || (entry.tag ? 'tag' : 'file');
                const indicator =
                  kindType === 'tag' && entry.tag
                    ? `${entry.tag.type}: ${entry.tag.value}`
                    : entry.hashes?.sha256 || entry.hashes?.sha1 || entry.hashes?.md5 || entry.id;
                const reasons = (entry.sources ?? [])
                  .flatMap((s) => s.reason ?? [])
                  .join('; ');
                return (
                  <tr key={entry.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={entry.enabled}
                        onClick={() => void handleToggle(entry)}
                        className={`relative inline-flex h-5 w-9 rounded-full border-2 border-transparent transition-colors ${
                          entry.enabled ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'
                        }`}
                      >
                        <span
                          className={`inline-block h-4 w-4 rounded-full bg-white shadow transform transition-transform ${
                            entry.enabled ? 'translate-x-4' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </td>
                    <td className="px-4 py-2.5 font-mono uppercase text-[10px]">
                      <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800">
                        {kindType}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-900 dark:text-slate-100 max-w-md truncate">
                      {indicator}
                    </td>
                    <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400 max-w-xs truncate">
                      {reasons || '—'}
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 whitespace-nowrap">
                      {formatRelativeTime(entry.added)}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDelete(entry)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-slate-500">
                    No {kind} entries found.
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
        title={`Add ${title} Entry`}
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
              onClick={() => void handleAdd()}
              className={`px-4 py-1.5 rounded-lg text-white text-xs font-semibold disabled:opacity-50 ${
                isBadlist ? 'bg-red-600 hover:bg-red-500' : 'bg-emerald-600 hover:bg-emerald-500'
              }`}
            >
              {saving ? 'Adding…' : `Add to ${title}`}
            </button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setEntryType('file')}
              className={`flex-1 py-2 rounded-lg border font-semibold ${
                entryType === 'file'
                  ? 'border-sky-500 bg-sky-500/10 text-sky-600 dark:text-sky-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              File Hash
            </button>
            <button
              type="button"
              onClick={() => setEntryType('tag')}
              className={`flex-1 py-2 rounded-lg border font-semibold ${
                entryType === 'tag'
                  ? 'border-sky-500 bg-sky-500/10 text-sky-600 dark:text-sky-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-500'
              }`}
            >
              IOC Tag
            </button>
          </div>

          {entryType === 'file' ? (
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                File Hash (SHA256 / SHA1 / MD5)
              </label>
              <input
                type="text"
                value={hashValue}
                onChange={(e) => setHashValue(e.target.value)}
                placeholder="64-character SHA256 hex digest"
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Tag Type
                </label>
                <input
                  type="text"
                  value={tagType}
                  onChange={(e) => setTagType(e.target.value)}
                  placeholder="network.static.domain"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Tag Value
                </label>
                <input
                  type="text"
                  value={tagValue}
                  onChange={(e) => setTagValue(e.target.value)}
                  placeholder="evil.example.com"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 font-mono"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Reason
            </label>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Analyst justification"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
