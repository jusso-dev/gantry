import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { heuristicApi } from '../api/client';
import type { Heuristic } from '../api/types';
import { useToast } from '../context/ToastContext';
import { ScorePill } from '../components/VerdictBadge';

export function HeuristicsPage() {
  const toast = useToast();
  const [items, setItems] = useState<Heuristic[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await heuristicApi.list({ query: query || undefined, rows: 200 });
      setItems(res.items ?? []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load heuristics');
    } finally {
      setLoading(false);
    }
  }, [query, toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = items.filter((h) => {
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      h.heur_id.toLowerCase().includes(q) ||
      h.name.toLowerCase().includes(q) ||
      (h.service_name || '').toLowerCase().includes(q) ||
      h.description.toLowerCase().includes(q) ||
      (h.attack_id ?? []).some((a) => a.toLowerCase().includes(q))
    );
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
            Detection Heuristics
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Scoring rules, caps, MITRE ATT&CK mappings, and hit statistics across all registered services.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3">
        <div className="relative max-w-md">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by heuristic ID, service, ATT&CK ID, or description…"
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-slate-500">
              <tr>
                <th className="px-4 py-3">ID</th>
                <th className="px-4 py-3">Service</th>
                <th className="px-4 py-3">Name & Description</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Max</th>
                <th className="px-4 py-3">ATT&CK</th>
                <th className="px-4 py-3">Hits</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-slate-800/70">
              {filtered.map((h) => (
                <tr key={h.heur_id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 font-mono font-semibold text-sky-600 dark:text-sky-400 whitespace-nowrap">
                    {h.heur_id}
                  </td>
                  <td className="px-4 py-2.5 font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {h.service_name || h.heur_id.split('.')[0]}
                  </td>
                  <td className="px-4 py-2.5 max-w-md">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{h.name}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{h.description}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <ScorePill score={h.score} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">
                    {h.max_score ?? '—'}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {(h.attack_id ?? []).map((att) => (
                        <span
                          key={att}
                          className="px-1.5 py-0.5 rounded bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-300 font-mono text-[10px]"
                        >
                          {att}
                        </span>
                      ))}
                      {(h.attack_id ?? []).length === 0 && <span className="text-slate-400">—</span>}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {h.stats?.count ?? 0}
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-slate-500">
                    No heuristics registered or matching filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
