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
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-white">
          Global Search
        </h1>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Full-text & Lucene structured search across submissions, files, results, alerts, YARA, and lists.
        </p>
      </div>

      {/* Search Box */}
      <div className="relative">
        <form onSubmit={handleSubmit} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder='Lucene query e.g. score:>=500 AND type:executable/*'
              className="w-full pl-10 pr-10 py-2.5 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-sky-500"
            />
            <button
              type="button"
              onClick={() => setShowHelp((s) => !s)}
              title="Lucene syntax cheat-sheet"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-sky-500"
            >
              <HelpCircle className="w-4 h-4" />
            </button>
          </div>
          <button
            type="submit"
            className="px-5 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold transition-colors"
          >
            Search
          </button>
        </form>

        {showHelp && (
          <div className="mt-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 shadow-lg space-y-2">
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              Lucene Query Cheat-Sheet (click to try)
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
              {CHEATSHEET.map((item) => (
                <button
                  key={item.syntax}
                  type="button"
                  onClick={() => {
                    setQueryInput(item.syntax);
                    setActiveQuery(item.syntax);
                    setShowHelp(false);
                  }}
                  className="text-left p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-sky-500/60 bg-slate-50 dark:bg-slate-950/60 transition-colors"
                >
                  <div className="font-mono text-xs text-sky-600 dark:text-sky-400">
                    {item.syntax}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{item.desc}</div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Index Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800 pb-2">
        {INDEX_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setActiveIndex(t.id);
              setSearchParams({ q: activeQuery, index: t.id });
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
              activeIndex === t.id
                ? 'bg-sky-600 text-white'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Results + Facet Sidebar */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <aside className="lg:col-span-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
            <Filter className="w-3.5 h-3.5 text-sky-500" />
            Facets
          </div>
          {Object.keys(facets).length === 0 ? (
            <p className="text-xs text-slate-500">
              No facet aggregations for this query. Try filtering by index tab or Lucene field.
            </p>
          ) : (
            Object.entries(facets).map(([facetName, entries]) => (
              <div key={facetName} className="space-y-1.5">
                <div className="text-[11px] font-mono uppercase text-slate-400">{facetName}</div>
                <div className="space-y-1">
                  {entries.slice(0, 8).map((e) => (
                    <button
                      key={e.value}
                      type="button"
                      onClick={() => applyFacet(facetName, e.value)}
                      className="w-full flex items-center justify-between px-2 py-1 rounded text-xs hover:bg-slate-100 dark:hover:bg-slate-800 text-left"
                    >
                      <span className="truncate text-slate-700 dark:text-slate-300">{e.value}</span>
                      <span className="font-mono text-[11px] text-slate-400">{e.count}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))
          )}
        </aside>

        <div className="lg:col-span-9 space-y-3">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>
              {loading ? 'Searching…' : `${total.toLocaleString()} result(s) in `}
              <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                {activeIndex}
              </span>
            </span>
          </div>

          {loading ? (
            <div className="py-16 flex items-center justify-center gap-2 text-xs text-slate-500">
              <Loader2 className="w-4 h-4 animate-spin text-sky-500" /> Executing query…
            </div>
          ) : items.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-800 p-12 text-center text-sm text-slate-500">
              No results matched <code className="font-mono">{activeQuery}</code>.
            </div>
          ) : (
            items.map((item, idx) => {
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

              return (
                <Link
                  key={String(item.sid || item.alert_id || item.sha256 || item.id || idx)}
                  to={href}
                  className="block rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 hover:border-sky-500/60 transition-colors"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[10px] uppercase text-slate-600 dark:text-slate-400">
                        {kind}
                      </span>
                      {score !== undefined && <VerdictBadge score={score} compact />}
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {getItemTitle(item)}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {typeof item.classification === 'string' && (
                        <ClassificationBadge classification={item.classification} size="xs" />
                      )}
                      {ts && (
                        <span className="text-[11px] text-slate-400">{formatRelativeTime(ts)}</span>
                      )}
                      <ExternalLink className="w-3.5 h-3.5 text-slate-400" />
                    </div>
                  </div>
                  <div className="mt-2 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    {String(
                      item.description ||
                        item.sha256 ||
                        item.sid ||
                        item.service_name ||
                        item.query ||
                        ''
                    )}
                  </div>
                </Link>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
