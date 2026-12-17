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
import { scoreToVerdict } from '../lib/verdict';
import { formatRelativeTime, formatTimestamp } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { ScorePill, SubmissionStateBadge, VerdictBadge } from '../components/VerdictBadge';

type VerdictFilter = 'all' | 'malicious' | 'suspicious' | 'info' | 'safe';

const PAGE_SIZE = 20;

export function SubmissionsPage() {
  const navigate = useNavigate();
  const toast = useToast();

  const [items, setItems] = useState<Submission[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [searchInput, setSearchInput] = useState('');
  const [activeQuery, setActiveQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await submissionApi.list({
        query: activeQuery || undefined,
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
  }, [activeQuery, offset, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const onWs = () => void load();
    window.addEventListener('gantry:ws-event', onWs);
    return () => window.removeEventListener('gantry:ws-event', onWs);
  }, [load]);

  const filteredItems = items.filter((sub) => {
    if (verdictFilter === 'all') return true;
    const v = scoreToVerdict(sub.max_score ?? 0);
    if (verdictFilter === 'malicious') return v === 'malicious' || v === 'highly_malicious';
    return v === verdictFilter;
  });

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

  const handleDelete = async (e: React.MouseEvent, sid: string) => {
    e.stopPropagation();
    if (!window.confirm(`Delete submission ${sid}?`)) return;
    try {
      await submissionApi.delete(sid);
      toast.success(`Deleted submission ${sid}`);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Submissions
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {total.toLocaleString()} total submissions recorded in Gantry.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <Link
            to="/submit"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
          >
            <Upload className="w-3.5 h-3.5" />
            Submit Sample
          </Link>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setOffset(0);
            setActiveQuery(searchInput.trim());
          }}
          className="relative flex-1 min-w-[240px] max-w-md"
        >
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter by filename, SID, hash, submitter…"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </form>

        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'malicious', label: 'Malicious' },
              { id: 'suspicious', label: 'Suspicious' },
              { id: 'info', label: 'Info' },
              { id: 'safe', label: 'Safe' },
            ] as const
          ).map((pill) => (
            <button
              key={pill.id}
              type="button"
              onClick={() => setVerdictFilter(pill.id)}
              className={`px-3 py-1 rounded-full text-xs font-medium border transition-colors ${
                verdictFilter === pill.id
                  ? 'bg-sky-600 text-white border-sky-600'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {pill.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">Verdict</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Description / Filename</th>
                <th className="px-4 py-3">Files</th>
                <th className="px-4 py-3">Classification</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Submitted</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {filteredItems.map((sub) => (
                <tr
                  key={sub.sid}
                  onClick={() => navigate(`/submission/${sub.sid}`)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <VerdictBadge score={sub.max_score} showScore={false} />
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <ScorePill score={sub.max_score} />
                  </td>
                  <td className="px-4 py-2.5 max-w-md">
                    <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                      {sub.params?.description || sub.files?.[0]?.name || sub.sid}
                    </div>
                    <div className="font-mono text-[10px] text-slate-400 flex items-center gap-2">
                      <span>{sub.sid}</span>
                      {sub.params?.submitter && <span>• {sub.params.submitter}</span>}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {sub.file_count}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <ClassificationBadge classification={sub.classification} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <SubmissionStateBadge state={sub.state} errorCount={sub.error_count} />
                  </td>
                  <td
                    className="px-4 py-2.5 text-slate-500 whitespace-nowrap"
                    title={formatTimestamp(sub.times?.submitted)}
                  >
                    {formatRelativeTime(sub.times?.submitted)}
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap text-right">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        onClick={(e) => void handleResubmit(e, sub.sid)}
                        title="Resubmit"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-sky-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={(e) => void handleDelete(e, sub.sid)}
                        title="Delete submission"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && filteredItems.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-slate-500">
                    No matching submissions found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between px-4 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/50 text-xs">
          <span className="text-slate-500">
            Page <span className="font-mono font-semibold">{currentPage}</span> of{' '}
            <span className="font-mono font-semibold">{totalPages}</span> ({total} total)
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset((o) => o + PAGE_SIZE)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
