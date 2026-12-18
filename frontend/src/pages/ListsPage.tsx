import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Search, ShieldBan, ShieldCheck, Trash2 } from 'lucide-react';
import { listApi } from '../api/client';
import type { ListEntry } from '../api/types';
import { formatRelativeTime } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ConfirmModal, Modal } from '../components/Modal';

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
  const [deleteTarget, setDeleteTarget] = useState<ListEntry | null>(null);
  const [deleting, setDeleting] = useState(false);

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

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await listApi.delete(kind, deleteTarget.id);
      toast.success(`Removed entry from ${title}`);
      setDeleteTarget(null);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          {isBadlist ? (
            <ShieldBan className="w-5 h-5 text-[var(--verdict-critical)] shrink-0" strokeWidth={1.75} />
          ) : (
            <ShieldCheck className="w-5 h-5 text-[var(--verdict-safe)] shrink-0" strokeWidth={1.75} />
          )}
          <div>
            <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
              {title}
            </h1>
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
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
            className="g-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setModalOpen(true)}
            className="g-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Add entry
          </button>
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
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter by hash, tag type, or value…"
            className="g-input pl-9!"
          />
        </div>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="bg-[var(--color-paper-inset)] border-b border-[var(--color-rule)] text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Enabled</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">Indicator (Hash / Tag)</th>
                <th className="px-4 py-2.5 font-medium">Sources & Reason</th>
                <th className="px-4 py-2.5 font-medium text-right">Added</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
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
                  <tr key={entry.id} className={`g-row-hover ${entry.enabled ? '' : 'opacity-65'}`}>
                    <td className="px-4 py-2.5 align-middle">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={entry.enabled}
                        aria-label={`${entry.enabled ? 'Disable' : 'Enable'} entry ${entry.id}`}
                        onClick={() => void handleToggle(entry)}
                        className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full p-[2px] cursor-pointer transition-colors duration-[140ms] ${
                          entry.enabled
                            ? 'bg-[var(--color-accent)]'
                            : 'bg-[var(--color-rule-strong)]'
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 rounded-full bg-[var(--color-paper)] transition-transform duration-[140ms] ${
                            entry.enabled ? 'translate-x-3.5' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </td>
                    <td className="px-4 py-2.5 align-middle uppercase text-[10px] font-medium whitespace-nowrap">
                      <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]">
                        {kindType}
                      </span>
                    </td>
                    <td
                      className={`px-4 py-2.5 align-middle text-[var(--color-ink)] max-w-md truncate ${
                        kindType === 'tag' ? '' : 'font-mono'
                      }`}
                      title={indicator}
                    >
                      {indicator}
                    </td>
                    <td
                      className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] max-w-xs truncate"
                      title={reasons || undefined}
                    >
                      {reasons || '—'}
                    </td>
                    <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                      {formatRelativeTime(entry.added)}
                    </td>
                    <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(entry)}
                        className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                        title={`Delete from ${title}`}
                        aria-label={`Delete entry ${entry.id}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-[var(--color-muted)]">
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
              className="g-btn-secondary"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleAdd()}
              className="g-btn-primary"
            >
              {saving ? 'Adding…' : `Add to ${title}`}
            </button>
          </>
        }
      >
        <div className="space-y-3.5 text-xs">
          <div className="grid grid-cols-2 border-b border-[var(--color-rule)]">
            <button
              type="button"
              onClick={() => setEntryType('file')}
              className={`py-2 text-xs font-medium border-b-2 -mb-px cursor-pointer transition-colors duration-[140ms] ${
                entryType === 'file'
                  ? 'border-[var(--color-accent)] text-[var(--color-ink)] font-semibold'
                  : 'border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              File Hash
            </button>
            <button
              type="button"
              onClick={() => setEntryType('tag')}
              className={`py-2 text-xs font-medium border-b-2 -mb-px cursor-pointer transition-colors duration-[140ms] ${
                entryType === 'tag'
                  ? 'border-[var(--color-accent)] text-[var(--color-ink)] font-semibold'
                  : 'border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              IOC Tag
            </button>
          </div>

          {entryType === 'file' ? (
            <div>
              <label className="block font-medium text-[var(--color-ink-2)] mb-1">
                File Hash (SHA256 / SHA1 / MD5)
              </label>
              <input
                type="text"
                value={hashValue}
                onChange={(e) => setHashValue(e.target.value)}
                placeholder="64-character SHA256 hex digest"
                className="g-input font-mono"
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-[var(--color-ink-2)] mb-1">
                  Tag Type
                </label>
                <input
                  type="text"
                  value={tagType}
                  onChange={(e) => setTagType(e.target.value)}
                  placeholder="network.static.domain"
                  className="g-input"
                />
              </div>
              <div>
                <label className="block font-medium text-[var(--color-ink-2)] mb-1">
                  Tag Value
                </label>
                <input
                  type="text"
                  value={tagValue}
                  onChange={(e) => setTagValue(e.target.value)}
                  placeholder="evil.example.com"
                  className="g-input"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block font-medium text-[var(--color-ink-2)] mb-1">
              Reason
            </label>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Analyst justification"
              className="g-input"
            />
          </div>
        </div>
      </Modal>

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title={`Remove ${title} Entry`}
        confirmLabel={deleting ? 'Removing…' : 'Remove entry'}
        busy={deleting}
        message={
          <>
            Remove entry{' '}
            <span className="font-mono font-semibold text-[var(--color-ink)] break-all">
              {deleteTarget?.id}
            </span>{' '}
            from {title}?
          </>
        }
      />
    </div>
  );
}
