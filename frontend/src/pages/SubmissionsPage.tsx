import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { submissionApi } from '../api/client';
import type { Submission } from '../api/types';
import { deletedMessage, formatRelativeTime, formatTimestamp } from '../lib/format';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { ConfirmModal } from '../components/Modal';
import { ScorePill, SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';
import { useLiveReload } from '../hooks/useLiveReload';

type VerdictFilter = 'all' | 'malicious' | 'suspicious' | 'info' | 'safe';

const PAGE_SIZE = 20;

const VERDICT_FILTERS: Array<{ id: VerdictFilter; label: string; clause?: string }> = [
  { id: 'all', label: 'All' },
  { id: 'malicious', label: 'Malicious', clause: 'max_score:>=500' },
  { id: 'suspicious', label: 'Suspicious', clause: 'max_score:[100 TO 499]' },
  { id: 'info', label: 'Info', clause: 'max_score:[0 TO 99]' },
  { id: 'safe', label: 'Safe', clause: 'max_score:<0' },
];

export function SubmissionsPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const navigate = useNavigate();
  const toast = useToast();

  const [items, setItems] = useState<Submission[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [searchInput, setSearchInput] = useState('');
  const [activeQuery, setActiveQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [loading, setLoading] = useState(true);
  const [deleteTargetSid, setDeleteTargetSid] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const clause = VERDICT_FILTERS.find((f) => f.id === verdictFilter)?.clause;
    const query = [activeQuery && `(${activeQuery})`, clause].filter(Boolean).join(' AND ');
    try {
      const res = await submissionApi.list({
        query: query || undefined,
        offset,
        rows: PAGE_SIZE,
      });
      setItems(res.items ?? []);
      setTotal(res.total ?? (res.items?.length ?? 0));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load submissions');
    } finally {
      setLoading(false);
    }
  }, [activeQuery, verdictFilter, offset, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  useLiveReload('submission', load);

  const handleResubmit = async (e: React.MouseEvent, sid: string) => {
    e.stopPropagation();
    try {
      const next = await submissionApi.resubmit(sid);
      toast.success(`Resubmitted as ${next.sid}`);
      navigate(`/submission/${next.sid}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Resubmit failed');
    }
  };

  const handleDeleteClick = (e: React.MouseEvent, sid: string) => {
    e.stopPropagation();
    setDeleteTargetSid(sid);
  };

  const confirmDelete = async () => {
    if (!deleteTargetSid) return;
    setDeleting(true);
    try {
      const deleted = await submissionApi.delete(deleteTargetSid);
      toast.success(deletedMessage(deleteTargetSid, deleted));
      setDeleteTargetSid(null);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Submissions
          </h1>
          <p className="text-xs tabular-nums text-[var(--color-muted)] mt-1">
            {total.toLocaleString()} submissions
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void load()}
            className="g-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link to="/submit" className="g-btn-primary">
            <Upload className="w-3.5 h-3.5" />
            Submit file
          </Link>
        </div>
      </div>

      {/* Unified Filter Toolbar + Hairline Ledger Table */}
      <section className="g-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--color-rule)] flex flex-wrap items-center justify-between gap-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setOffset(0);
              setActiveQuery(searchInput.trim());
            }}
            className="relative flex-1 min-w-[220px] max-w-md"
          >
            <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              aria-label="Filter submissions"
              placeholder="Filter by filename, SID, hash, submitter…"
              className="g-input h-8 pl-8 text-xs"
            />
          </form>

          <div
            role="group"
            aria-label="Filter by verdict"
            className="inline-flex flex-wrap items-center rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5"
          >
            {VERDICT_FILTERS.map((opt) => {
              const active = verdictFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setOffset(0);
                    setVerdictFilter(opt.id);
                  }}
                  className={`px-2.5 py-1 rounded-[3px] text-xs font-medium whitespace-nowrap transition-[background-color,color] ${
                    active
                      ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)]'
                      : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-xs text-left border-collapse">
            <thead className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
              <tr>
                <th className="px-4 py-2.5 font-medium">Verdict</th>
                <th className="px-4 py-2.5 font-medium">Score</th>
                <th className="px-4 py-2.5 font-medium">Description / sample</th>
                <th className="px-4 py-2.5 font-medium text-right">Files</th>
                <th className="px-4 py-2.5 font-medium">Classification</th>
                <th className="px-4 py-2.5 font-medium">State</th>
                <th className="px-4 py-2.5 font-medium text-right">Submitted</th>
                <th className="px-4 py-2.5 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {items.map((sub) => (
                <tr
                  key={sub.sid}
                  onClick={() => navigate(`/submission/${sub.sid}`)}
                  className="g-row-hover cursor-pointer"
                >
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <VerdictBadge score={sub.max_score} showScore={false} />
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <ScorePill score={sub.max_score} />
                  </td>
                  <td className="px-4 py-2.5 max-w-md">
                    <Link
                      to={`/submission/${sub.sid}`}
                      onClick={(e) => e.stopPropagation()}
                      className="block font-medium text-[var(--color-ink)] truncate hover:underline"
                    >
                      {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                    </Link>
                    <div className="text-[10px] text-[var(--color-muted)] flex items-center gap-2 truncate">
                      <span className="font-mono">{sub.sid}</span>
                      {sub.params?.submitter && <span>· {sub.params.submitter}</span>}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 tabular-nums text-[var(--color-ink-2)] text-right whitespace-nowrap">
                    {sub.file_count}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <ClassificationBadge classification={sub.classification} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                  </td>
                  <td
                    className="px-4 py-2.5 text-[11px] tabular-nums text-[var(--color-muted)] text-right whitespace-nowrap"
                    title={formatTimestamp(sub.times?.submitted)}
                  >
                    {formatRelativeTime(sub.times?.submitted)}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap text-right">
                    <div className="inline-flex items-center gap-0.5">
                      <button
                        type="button"
                        onClick={(e) => void handleResubmit(e, sub.sid)}
                        title="Resubmit"
                        aria-label={`Resubmit ${sub.sid}`}
                        className="g-btn-ghost h-7 w-7 px-0"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                      </button>
                      {(isAdmin || sub.params?.submitter === user?.username) && (
                        <button
                          type="button"
                          onClick={(e) => handleDeleteClick(e, sub.sid)}
                          title="Delete submission"
                          aria-label={`Delete ${sub.sid}`}
                          className="g-btn-ghost h-7 w-7 px-0 hover:text-[var(--verdict-critical)]"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && items.length === 0 && (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-12 text-center text-xs text-[var(--color-muted)]"
                  >
                    No matching submissions found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        <div className="flex items-center justify-between px-4 py-2.5 border-t border-[var(--color-rule)] text-xs">
          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
            Page <span className="text-[var(--color-ink)] font-semibold">{currentPage}</span> of{' '}
            <span className="text-[var(--color-ink)] font-semibold">{totalPages}</span> ({total.toLocaleString()} total)
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              className="g-btn-secondary h-7 px-2.5 text-xs"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((o) => o + PAGE_SIZE)}
              className="g-btn-secondary h-7 px-2.5 text-xs"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </section>

      <ConfirmModal
        open={deleteTargetSid !== null}
        onClose={() => setDeleteTargetSid(null)}
        onConfirm={confirmDelete}
        title="Delete Submission"
        confirmLabel={deleting ? 'Deleting…' : 'Delete submission'}
        busy={deleting}
        message={
          <>
            Permanently delete submission{' '}
            <span className="font-mono font-semibold text-[var(--color-ink)]">
              {deleteTargetSid}
            </span>{' '}
            with its results and files? Files that another submission, a transfer, or an external share
            uses are kept.{isAdmin ? '' : ' So are files that raised an alert.'} This cannot be undone.
          </>
        }
      />
    </div>
  );
}
