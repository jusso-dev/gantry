import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { heuristicApi } from '../api/client';
import { FilterInput } from '../components/FilterInput';
import type { Heuristic } from '../api/types';
import { useToast } from '../context/ToastContext';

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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            Detection heuristics
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="g-btn-secondary"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
          Refresh
        </button>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--color-rule)]">
          <FilterInput label="Filter heuristics" placeholder="ID, name, service, or ATT&amp;CK technique" value={query} onChange={setQuery} />
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">ID</th>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Service</th>
                <th className="px-4 py-2.5 font-medium text-right">Score</th>
                <th className="px-4 py-2.5 font-medium">ATT&CK</th>
                <th className="px-4 py-2.5 font-medium text-right">Hits</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {filtered.map((h) => (
                <tr key={h.heur_id} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                    {h.heur_id}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="font-medium text-[var(--color-ink)]">{h.name}</div>
                    <div className="text-[11px] text-[var(--color-muted)] mt-0.5">{h.description}</div>
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                    {h.service_name || h.heur_id.split('.')[0]}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                    {h.score}
                    {!!h.max_score && h.max_score > h.score && (
                      <span className="text-[var(--color-muted)]"> to {h.max_score}</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)]">
                    {(h.attack_id ?? []).join(', ')}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                    {(h.stats?.count ?? 0).toLocaleString()}
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-[var(--color-muted)]">
                    No heuristic matches.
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
