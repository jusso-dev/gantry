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
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
            Detection Heuristics
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-0.5">
            Scoring rules, caps, MITRE ATT&CK mappings, and hit statistics across all registered services.
          </p>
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
            placeholder="Filter by heuristic ID, service, ATT&CK ID, or description…"
            className="g-input pl-9!"
          />
        </div>
      </div>

      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border-collapse">
            <thead>
              <tr className="bg-[var(--color-paper-inset)] border-b border-[var(--color-rule)] font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">ID</th>
                <th className="px-4 py-2.5 font-medium">Service</th>
                <th className="px-4 py-2.5 font-medium">Name & Description</th>
                <th className="px-4 py-2.5 font-medium">Score</th>
                <th className="px-4 py-2.5 font-medium text-right">Max</th>
                <th className="px-4 py-2.5 font-medium">ATT&CK</th>
                <th className="px-4 py-2.5 font-medium text-right">Hits</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {filtered.map((h) => (
                <tr key={h.heur_id} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-mono font-semibold text-[var(--color-accent)] whitespace-nowrap">
                    {h.heur_id}
                  </td>
                  <td className="px-4 py-2.5 align-middle font-medium text-[var(--color-ink-2)] whitespace-nowrap">
                    {h.service_name || h.heur_id.split('.')[0]}
                  </td>
                  <td className="px-4 py-2.5 align-middle max-w-md">
                    <div className="font-semibold text-[var(--color-ink)]">{h.name}</div>
                    <div className="text-[11px] text-[var(--color-muted)] mt-0.5">
                      {h.description}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    <ScorePill score={h.score} />
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right font-mono tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                    {h.max_score ?? '—'}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="flex flex-wrap gap-1">
                      {(h.attack_id ?? []).map((att) => (
                        <span
                          key={att}
                          className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--verdict-malicious-rule)] bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)] font-mono text-[10px]"
                        >
                          {att}
                        </span>
                      ))}
                      {(h.attack_id ?? []).length === 0 && (
                        <span className="font-mono text-[var(--color-muted)]">—</span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right font-mono tabular-nums text-[var(--color-ink)] whitespace-nowrap">
                    {(h.stats?.count ?? 0).toLocaleString()}
                  </td>
                </tr>
              ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-[var(--color-muted)]">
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
