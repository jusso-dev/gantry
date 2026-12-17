import React, { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ExternalLink, Filter, HelpCircle, Loader2, Search } from 'lucide-react';
import { searchApi } from '../api/client';
import { formatRelativeTime } from '../lib/format';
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
    const clause = `${field}:"${value}"`;
    const nextQ = activeQuery && activeQuery !== '*' ? `${activeQuery} AND ${clause}` : clause;
    setQueryInput(nextQ);
    setActiveQuery(nextQ);
    setSearchParams({ q: nextQ, index: activeIndex });
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-[var(--color-ink)]">
          Global Search
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-0.5">
          Full-text & Lucene structured search across submissions, files, results, alerts, YARA, and lists.
        </p>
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
              placeholder='Lucene query e.g. score:>=500 AND type:executable/*'
              className="g-input pl-9! pr-9! font-mono text-xs"
            />
            <button
              type="button"
              onClick={() => setShowHelp((s) => !s)}
              title="Lucene syntax cheat-sheet"
              aria-label="Toggle Lucene syntax cheat-sheet"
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
            <div className="g-panel-header bg-[var(--color-paper-inset)]">
              <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
                Lucene Query Cheat-Sheet (click to execute)
              </span>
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
      <div className="flex flex-wrap gap-1 border-b border-[var(--color-rule)]">
        {INDEX_TABS.map((t) => {
          const isActive = activeIndex === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setActiveIndex(t.id);
                setSearchParams({ q: activeQuery, index: t.id });
              }}
              className={`px-3 py-2 text-xs font-medium border-b-2 -mb-px cursor-pointer whitespace-nowrap transition-colors duration-[140ms] ${
                isActive
                  ? 'border-[var(--color-accent)] text-[var(--color-ink)] font-semibold'
                  : 'border-transparent text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:border-[var(--color-rule-strong)]'
              }`}
            >
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Results + Facet Sidebar */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <aside className="lg:col-span-3 g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-ink)]">
              <Filter className="w-3.5 h-3.5 text-[var(--color-accent)]" strokeWidth={1.75} />
              Facets
            </div>
          </div>
          <div className="p-3.5 space-y-4">
            {Object.keys(facets).length === 0 ? (
              <p className="text-xs text-[var(--color-muted)] leading-relaxed">
                No facet aggregations for this query. Try filtering by index tab or Lucene field.
              </p>
            ) : (
              Object.entries(facets).map(([facetName, entries]) => (
                <div key={facetName} className="space-y-1">
                  <div className="font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--color-muted)] px-1.5">
                    {facetName}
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
                        <span className="font-mono text-[11px] tabular-nums text-[var(--color-muted)] shrink-0">
                          {e.count.toLocaleString()}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </aside>

        <div className="lg:col-span-9 g-surface overflow-hidden">
          <div className="g-panel-header bg-[var(--color-paper-inset)]">
            <span className="text-xs text-[var(--color-muted)] tabular-nums">
              {loading ? 'Searching…' : `${total.toLocaleString()} result(s) in `}
              {!loading && (
                <span className="font-mono font-semibold text-[var(--color-ink)]">
                  {activeIndex}
                </span>
              )}
            </span>
            <span className="font-mono text-[11px] text-[var(--color-muted)] truncate max-w-xs">
              {activeQuery}
            </span>
          </div>

          {loading ? (
            <div className="py-16 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin text-[var(--color-accent)]" />
              Executing query…
            </div>
          ) : items.length === 0 ? (
            <div className="p-12 text-center text-xs text-[var(--color-muted)]">
              No results matched{' '}
              <code className="font-mono text-[var(--color-ink)]">{activeQuery}</code>.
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
                        <span className="px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] font-mono text-[10px] uppercase text-[var(--color-muted)] shrink-0">
                          {kind}
                        </span>
                        {score !== undefined && <VerdictBadge score={score} compact />}
                        <span className="text-xs font-semibold text-[var(--color-ink)] truncate">
                          {getItemTitle(item)}
                        </span>
                      </div>
                      <div className="flex items-center gap-2.5 shrink-0">
                        {typeof item.classification === 'string' && (
                          <ClassificationBadge classification={item.classification} size="xs" />
                        )}
                        {ts && (
                          <span className="font-mono text-[11px] tabular-nums text-[var(--color-muted)]">
                            {formatRelativeTime(ts)}
                          </span>
                        )}
                        <ExternalLink className="w-3.5 h-3.5 text-[var(--color-muted)]" strokeWidth={1.75} />
                      </div>
                    </div>
                    {detailLine && (
                      <div className="mt-1 font-mono text-[11px] text-[var(--color-muted)] truncate">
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
