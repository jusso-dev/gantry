import React, { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { HelpCircle, Loader2, Search } from 'lucide-react';
import { searchApi } from '../api/client';
import { formatRelativeTime, inWords } from '../lib/format';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { VerdictBadge } from '../components/VerdictBadge';

const INDEX_TABS = [
  { id: 'all', label: 'All' },
  { id: 'submission', label: 'Submissions' },
  { id: 'file', label: 'Files' },
  { id: 'result', label: 'Results' },
  { id: 'alert', label: 'Alerts' },
  { id: 'signature', label: 'Signatures' },
  { id: 'heuristic', label: 'Heuristics' },
  { id: 'badlist', label: 'Badlist' },
  { id: 'safelist', label: 'Safelist' },
  { id: 'workflow', label: 'Workflows' },
] as const;

const CHEATSHEET = [
  { syntax: 'score:>=500', desc: 'Items with malicious score >= 500' },
  { syntax: 'type:executable/*', desc: 'Wildcard file type matching' },
  { syntax: 'labels:ransomware', desc: 'Alerts or records tagged ransomware' },
  { syntax: 'service_name:YaraScanner AND score:>100', desc: 'Boolean AND / OR / NOT queries' },
  { syntax: 'sha256:e3b0c442*', desc: 'Prefix hash lookup across indexes' },
  { syntax: 'created:>now-7d', desc: 'The last seven days (submissions and results)' },
  { syntax: 'created:now-1d/d', desc: 'All of yesterday (UTC). Dates such as 2026-12-24 work too' },
  { syntax: 'owner:admin', desc: 'Submissions by one person' },
];

function getItemLink(item: Record<string, unknown>, activeIndex: string): string {
  const kind = String(item._index || item.index || activeIndex);
  if (item.sid) return `/submission/${item.sid}`;
  if (item.alert_id) return `/alerts?id=${encodeURIComponent(String(item.alert_id))}`;
  if (kind === 'signature') return '/manage/signatures';
  if (kind === 'heuristic') return '/manage/heuristics';
  if (kind === 'badlist') return '/manage/badlist';
  if (kind === 'safelist') return '/manage/safelist';
  if (kind === 'workflow') return '/manage/workflows';
  return '/submissions';
}

function getItemTitle(item: Record<string, unknown>): string {
  const params = item.params as Record<string, unknown> | undefined;
  const file = item.file as Record<string, unknown> | undefined;
  return String(
    params?.description ||
      file?.name ||
      item.name ||
      item.title_text ||
      item.heur_id ||
      item.sha256 ||
      item.sid ||
      item.alert_id ||
      item.id ||
      'Record'
  );
}

export function SearchPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const toast = useToast();

  const initialQ = searchParams.get('q') || searchParams.get('query') || '*';
  const initialIdx = searchParams.get('index') || 'all';

  const [queryInput, setQueryInput] = useState(initialQ === '*' ? '' : initialQ);
  const [activeQuery, setActiveQuery] = useState(initialQ);
  const [activeIndex, setActiveIndex] = useState(initialIdx);
  const [showHelp, setShowHelp] = useState(false);

  const [items, setItems] = useState<Array<Record<string, unknown>>>([]);
  const [total, setTotal] = useState(0);
  const [facets, setFacets] = useState<Record<string, Array<{ value: string; count: number }>>>({});
  const [loading, setLoading] = useState(false);

  const runSearch = useCallback(async () => {
    setLoading(true);
    try {
      const res = await searchApi.search<Record<string, unknown>>(activeIndex, {
        query: activeQuery || '*',
        rows: 40,
        offset: 0,
      });
      setItems(res.items ?? []);
      setTotal(res.total ?? (res.items?.length ?? 0));

      const normalizedFacets: Record<string, Array<{ value: string; count: number }>> = {};
      if (res.facets) {
        for (const [k, raw] of Object.entries(res.facets)) {
          if (Array.isArray(raw)) {
            normalizedFacets[k] = raw;
          } else if (raw && typeof raw === 'object') {
            normalizedFacets[k] = Object.entries(raw).map(([value, count]) => ({
              value,
              count: Number(count),
            }));
          }
        }
      }
      setFacets(normalizedFacets);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Search failed');
    } finally {
      setLoading(false);
    }
  }, [activeIndex, activeQuery, toast]);

  useEffect(() => {
    void runSearch();
  }, [runSearch]);

  useEffect(() => {
    const qParam = searchParams.get('q') || searchParams.get('query');
    if (qParam !== null && qParam !== activeQuery) {
      setQueryInput(qParam === '*' ? '' : qParam);
      setActiveQuery(qParam || '*');
    }
  }, [searchParams, activeQuery]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const nextQ = queryInput.trim() || '*';
    setActiveQuery(nextQ);
    setSearchParams({ q: nextQ, index: activeIndex });
  };

  const applyFacet = (field: string, value: string) => {
    // Which kind of record it is, not a field of the records.
    if (field === 'index') {
      setActiveIndex(value);
      setSearchParams({ q: activeQuery, index: value });
      return;
    }
    const clause = `${field}:"${value}"`;
    const nextQ = activeQuery && activeQuery !== '*' ? `${activeQuery} AND ${clause}` : clause;
    setQueryInput(nextQ);
    setActiveQuery(nextQ);
    setSearchParams({ q: nextQ, index: activeIndex });
  };

  // The tabs above narrow down by kind already.
  const facetList = Object.entries(facets).filter(([name, entries]) => name !== 'index' && entries.length > 0);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
          Search
        </h1>
      </div>

      {/* Search Bar */}
      <div className="space-y-2">
        <form onSubmit={handleSubmit} className="flex gap-2">
          <div className="relative flex-1">
            <Search
              className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
              strokeWidth={1.75}
            />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              aria-label="Query"
              placeholder="Words, or a query such as score:>=500"
              className="g-input pl-9! pr-9! text-xs"
            />
            <button
              type="button"
              onClick={() => setShowHelp((s) => !s)}
              title="Examples of queries"
              aria-label="Show examples of queries"
              className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-[var(--radius-xs)] cursor-pointer transition-colors duration-[140ms] ${
                showHelp
                  ? 'text-[var(--color-accent)]'
                  : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
              }`}
            >
              <HelpCircle className="w-4 h-4" strokeWidth={1.75} />
            </button>
          </div>
          <button type="submit" className="g-btn-primary">
            Search
          </button>
        </form>

        {showHelp && (
          <div className="g-surface overflow-hidden">
            <div className="g-panel-header">
              <span className="text-[13px] font-semibold text-[var(--color-ink)]">Examples</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-[var(--color-rule)]">
              {CHEATSHEET.map((item) => (
                <button
                  key={item.syntax}
                  type="button"
                  onClick={() => {
                    setQueryInput(item.syntax);
                    setActiveQuery(item.syntax);
                    setShowHelp(false);
                  }}
                  className="text-left px-3.5 py-2.5 bg-[var(--color-paper-2)] hover:bg-[var(--color-paper-3)] cursor-pointer transition-colors duration-[140ms]"
                >
                  <div className="font-mono text-xs text-[var(--color-accent)]">
                    {item.syntax}
                  </div>
                  <div className="text-[11px] text-[var(--color-muted)] mt-0.5">{item.desc}</div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Underline Index Tabs */}
      <div role="tablist" aria-label="Search indexes" className="g-tabs">
        {INDEX_TABS.map((t) => {
          const isActive = activeIndex === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => {
                setActiveIndex(t.id);
                setSearchParams({ q: activeQuery, index: t.id });
              }}
              className="g-tab"
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Results + Facet Sidebar */}
      <div className="flex flex-col lg:flex-row gap-6 items-start">
        {facetList.length > 0 && (
        <aside aria-label="Narrow down" className="w-full lg:w-52 shrink-0">
          <div className="space-y-4">
            {facetList.map(([facetName, entries]) => (
                <div key={facetName} className="space-y-1">
                  <div className="text-[11px] font-medium text-[var(--color-muted)] px-1.5">
                    {inWords(facetName)}
                  </div>
                  <div className="space-y-0.5">
                    {entries.slice(0, 8).map((e) => (
                      <button
                        key={e.value}
                        type="button"
                        onClick={() => applyFacet(facetName, e.value)}
                        className="w-full flex items-center justify-between gap-2 px-1.5 py-1 rounded-[var(--radius-xs)] text-xs text-left cursor-pointer hover:bg-[var(--color-paper-3)] transition-colors duration-[140ms]"
                      >
                        <span className="truncate text-[var(--color-ink-2)]">{e.value}</span>
                        <span className="text-[11px] tabular-nums text-[var(--color-muted)] shrink-0">
                          {e.count.toLocaleString()}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
          </div>
        </aside>
        )}

        <div className="w-full min-w-0 flex-1 g-surface overflow-hidden">
          <div className="g-panel-header">
            <span role="status" className="text-xs text-[var(--color-muted)] tabular-nums">
              {loading ? 'Searching…' : total === 1 ? '1 result' : `${total.toLocaleString()} results`}
            </span>
          </div>

          {loading ? (
            <div className="py-16 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin text-[var(--color-accent)]" />
              Searching…
            </div>
          ) : items.length === 0 ? (
            <div className="p-12 text-center text-xs text-[var(--color-muted)]">
              Nothing found.
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {items.map((item, idx) => {
                const score =
                  typeof item.max_score === 'number'
                    ? item.max_score
                    : typeof item.score === 'number'
                      ? item.score
                      : undefined;
                const kind = String(item._index || item.index || activeIndex);
                const ts =
                  (item.times as Record<string, string> | undefined)?.submitted ||
                  (item.reporting_ts as string | undefined) ||
                  (item.created as string | undefined) ||
                  (item.added as string | undefined);
                const href = getItemLink(item, activeIndex);
                const detailLine = String(
                  item.description ||
                    item.sha256 ||
                    item.sid ||
                    item.service_name ||
                    item.query ||
                    ''
                );

                return (
                  <Link
                    key={String(item.sid || item.alert_id || item.sha256 || item.id || idx)}
                    to={href}
                    className="block px-4 py-3 g-row-hover"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-xs font-medium text-[var(--color-ink)] truncate">
                          {getItemTitle(item).replace(/^Inspection of file: /, '')}
                        </span>
                        {score !== undefined && score >= 100 && <VerdictBadge score={score} compact />}
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0">
                        {typeof item.classification === 'string' && (
                          <ClassificationBadge classification={item.classification} size="xs" />
                        )}
                        {ts && (
                          <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
                            {formatRelativeTime(ts)}
                          </span>
                        )}
                        {activeIndex === 'all' && (
                          <span className="w-20 text-right text-[11px] text-[var(--color-muted)]">{inWords(kind)}</span>
                        )}
                      </div>
                    </div>
                    {detailLine && (
                      <div className="mt-1 text-[11px] text-[var(--color-muted)] truncate">
                        {detailLine}
                      </div>
                    )}
                  </Link>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
