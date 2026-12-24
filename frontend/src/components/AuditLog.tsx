import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Loader2, Lock, RefreshCw, Search } from 'lucide-react';
import { ApiError, systemApi } from '../api/client';
import type { AuditLogEntry } from '../api/types';
import { formatRelativeTime, formatTimestamp } from '../lib/format';

const PAGE = 50;
const REFRESH_MS = 10_000;
const TYPING_MS = 300;
const HIDDEN = '[hidden]';

function outcomeClass(outcome: string): string {
  const norm = outcome.toLowerCase();
  if (['ok', 'success', 'allowed', 'created', 'updated'].includes(norm)) {
    return 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]';
  }
  if (['denied', 'failed', 'failure', 'error', 'blocked'].includes(norm)) {
    return 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]';
  }
  return 'border-[var(--verdict-info-rule)] bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]';
}

const ACRONYMS = new Set(['api', 'cdr', 'dlp', 'id', 'ip', 'mfa', 'sha256', 'sid', 'sso', 'url']);

/** `client_ip` → `Client IP`, `is_admin` → `Admin` */
function fieldName(key: string): string {
  const words = key
    .replace(/^is_/, '')
    .split('_')
    .map((word) => (ACRONYMS.has(word) ? word.toUpperCase() : word))
    .join(' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function shown(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (Array.isArray(value) && value.every((v) => typeof v !== 'object')) {
    return value.length ? value.join(', ') : '—';
  }
  return typeof value === 'object' ? JSON.stringify(value, null, 1) : String(value);
}

/** Exact, with the time zone: entries are compared with the logs of other systems. */
function exactTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'long',
  }).format(date);
}

function OutcomeBadge({ outcome }: { outcome: string }) {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border text-[10px] font-semibold uppercase ${outcomeClass(outcome)}`}
    >
      {outcome}
    </span>
  );
}

type Change = { from?: unknown; to?: unknown };

function EntryDetail({ entry }: { entry: AuditLogEntry }) {
  const { changes, ...rest } = entry.detail ?? {};
  const changed = Object.entries((changes ?? {}) as Record<string, Change>);
  const others = Object.entries(rest).filter(([key]) => !changed.some(([field]) => field === key));
  return (
    <div className="space-y-3">
      {changed.length > 0 && (
        <table className="text-[11px] text-left">
          <thead className="text-[var(--color-muted)]">
            <tr>
              <th className="pr-6 pb-1 font-medium">Changed</th>
              <th className="pr-6 pb-1 font-medium">From</th>
              <th className="pb-1 font-medium">To</th>
            </tr>
          </thead>
          <tbody className="font-mono text-[var(--color-ink)] align-top">
            {changed.map(([field, { from, to }]) => (
              <tr key={field}>
                <td className="pr-6 py-0.5">{field}</td>
                {from === HIDDEN && to === HIDDEN ? (
                  <td colSpan={2} className="py-0.5 font-sans text-[var(--color-ink-2)]">
                    Yes, but the values are not recorded
                  </td>
                ) : (
                  <>
                    <td className="pr-6 py-0.5 break-all max-w-xs text-[var(--color-ink-2)]">
                      {shown(from)}
                    </td>
                    <td className="py-0.5 break-all max-w-xs font-semibold">{shown(to)}</td>
                  </>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {changes !== undefined && changed.length === 0 && (
        <p className="text-[11px] text-[var(--color-ink-2)]">Saved without changing a setting.</p>
      )}
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-[11px]">
        <dt className="text-[var(--color-muted)]">Outcome</dt>
        <dd>{entry.outcome}</dd>
        <dt className="text-[var(--color-muted)]">Time</dt>
        <dd className="tabular-nums">{exactTime(entry.ts)}</dd>
        <dt className="text-[var(--color-muted)]">Entry number</dt>
        <dd className="tabular-nums">{entry.id}</dd>
        {entry.target && (
          <>
            <dt className="text-[var(--color-muted)]">Target</dt>
            <dd className="font-mono break-all">{entry.target}</dd>
          </>
        )}
        {others.map(([key, value]) => (
          <Fragment key={key}>
            <dt className="text-[var(--color-muted)]">{fieldName(key)}</dt>
            <dd className="font-mono break-all whitespace-pre-wrap max-h-48 overflow-y-auto">
              {shown(value)}
            </dd>
          </Fragment>
        ))}
      </dl>
    </div>
  );
}

/** The security audit log, newest first, for administrators and auditors. */
export function AuditLog() {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  /** Written since the list was put together. Shown when asked for, so that rows stay in place. */
  const [waiting, setWaiting] = useState<{ page: AuditLogEntry[]; total: number } | null>(null);
  const [typed, setTyped] = useState('');
  const [filter, setFilter] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refused, setRefused] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);
  const [olderNote, setOlderNote] = useState('');
  const [open, setOpen] = useState<Set<number>>(new Set());
  const endRef = useRef<HTMLParagraphElement>(null);
  const moveFocusToEnd = useRef(false);
  // An answer to an earlier filter, or for a list that was replaced, must not be used.
  const now = useRef({ filter, entries });
  now.current = { filter, entries };

  const fetchPage = useCallback(
    (offset: number) =>
      systemApi.audit({
        limit: PAGE,
        offset,
        // Without a star, the server only finds actions with exactly this name.
        action: filter ? `${filter.replace(/\*+$/, '')}*` : undefined,
      }),
    [filter]
  );

  const showNewest = useCallback((page: AuditLogEntry[], newTotal: number) => {
    setEntries((before) => {
      const known = new Set(before.map((e) => e.id));
      // If all of them are new, some may be missing in between. Then start again.
      if (!page.some((e) => known.has(e.id))) return page;
      return [...page.filter((e) => !known.has(e.id)), ...before];
    });
    setTotal(newTotal);
    setWaiting(null);
  }, []);

  const loadNewest = useCallback(
    async (atOnce: boolean) => {
      try {
        const answer = await fetchPage(0);
        if (now.current.filter !== filter) return;
        const page = answer?.items ?? [];
        const newTotal = answer?.total ?? page.length;
        const shownNow = now.current.entries;
        if (atOnce || shownNow.length === 0) showNewest(page, newTotal);
        else if (page.length > 0 && page[0].id > shownNow[0].id) setWaiting({ page, total: newTotal });
        setLoaded(true);
        setError(null);
        setRefused(false);
      } catch (err) {
        if (now.current.filter !== filter) return;
        setRefused(err instanceof ApiError && err.statusCode === 403);
        setError(err instanceof Error ? err.message : 'Unable to load security audit log');
      }
    },
    [fetchPage, filter, showNewest]
  );

  useEffect(() => {
    setEntries([]);
    setWaiting(null);
    setLoaded(false);
    setError(null);
    setOlderError(null);
    setOlderNote('');
    now.current.entries = [];
    void loadNewest(true);
    const id = window.setInterval(() => void loadNewest(false), REFRESH_MS);
    return () => window.clearInterval(id);
  }, [loadNewest]);

  useEffect(() => {
    const id = window.setTimeout(() => setFilter(typed.trim()), TYPING_MS);
    return () => window.clearTimeout(id);
  }, [typed]);

  // The button that was used to load the last entries is gone.
  useEffect(() => {
    if (moveFocusToEnd.current) endRef.current?.focus();
    moveFocusToEnd.current = false;
  }, [entries]);

  const refresh = async () => {
    setRefreshing(true);
    await loadNewest(true);
    setRefreshing(false);
  };

  const loadOlder = async () => {
    const oldest = entries[entries.length - 1]?.id;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      // Entries that were written in the meantime move the older ones further down.
      let offset = entries.length + (waiting ? waiting.total - total : 0);
      for (;;) {
        const answer = await fetchPage(offset);
        const { filter: filterNow, entries: shownNow } = now.current;
        if (filterNow !== filter || shownNow[shownNow.length - 1]?.id !== oldest) return;
        const page = answer?.items ?? [];
        const older = page.filter((e) => e.id < oldest);
        if (older.length === 0 && page.length > 0) {
          offset += page.length;
          continue;
        }
        setEntries([...shownNow, ...older]);
        setOlderNote(`${older.length} older entries added.`);
        moveFocusToEnd.current = true;
        return;
      }
    } catch (err) {
      if (now.current.filter !== filter) return;
      setOlderError(err instanceof Error ? err.message : 'Unable to load older entries');
    } finally {
      setLoadingOlder(false);
    }
  };

  const toggle = (id: number) =>
    setOpen((was) => {
      const next = new Set(was);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const isAll = entries.length >= total;
  const about = filter ? ` with actions starting "${filter}"` : '';
  const newCount = waiting ? waiting.total - total : 0;

  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header flex-wrap">
        <div className="flex flex-wrap items-center gap-x-2">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">Security audit log</h2>
          {loaded && !refused && (
            <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
              {isAll
                ? `${total.toLocaleString()}${about}`
                : `Newest ${entries.length.toLocaleString()} of ${total.toLocaleString()}${about}`}
            </span>
          )}
        </div>

        {!refused && (
          <div className="flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setFilter(typed.trim());
              }}
              className="relative"
            >
              <Search
                className="w-3 h-3 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                placeholder="Action starts with, e.g. auth"
                className="g-input h-7 w-full sm:w-56 pl-7 text-[11px]"
                aria-label="Show actions starting with"
              />
            </form>
            <button
              type="button"
              onClick={() => void refresh()}
              disabled={refreshing}
              className="g-btn-secondary h-7 px-2.5 text-[11px]"
            >
              <RefreshCw
                className={`w-3 h-3 ${refreshing ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
          </div>
        )}
      </div>

      {refused ? (
        <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
          <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
          <span>
            Reading the audit log needs the highest clearance as well as the auditor role, because
            entries can name files of any classification.
          </span>
        </div>
      ) : (
        <>
          {error && (
            <div role="alert" className="px-4 py-3 text-xs text-[var(--verdict-critical)]">
              {error}
            </div>
          )}
          {waiting && newCount > 0 && (
            <button
              type="button"
              onClick={() => showNewest(waiting.page, waiting.total)}
              className="w-full px-4 py-2 border-b border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[11px] font-semibold text-[var(--color-ink)] cursor-pointer"
            >
              {newCount === 1 ? 'Show 1 new entry' : `Show ${newCount.toLocaleString()} new entries`}
            </button>
          )}
          <div className="overflow-x-auto">
            <table className="w-full sm:min-w-[620px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="pl-4 pr-1 py-2 w-6">
                    <span className="sr-only">Details</span>
                  </th>
                  <th className="px-2 py-2 font-medium">Time</th>
                  <th className="px-2 sm:px-4 py-2 font-medium">Actor</th>
                  <th className="px-2 sm:px-4 py-2 font-medium">Action</th>
                  <th className="hidden sm:table-cell px-4 py-2 font-medium">Target</th>
                  <th className="hidden sm:table-cell px-4 py-2 font-medium text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {entries.map((entry) => {
                  const isOpen = open.has(entry.id);
                  return (
                    <Fragment key={entry.id}>
                      <tr
                        className="g-row-hover cursor-pointer"
                        onClick={() => {
                          // Somebody who marks text to copy it does not want to open the row.
                          if (!window.getSelection()?.toString()) toggle(entry.id);
                        }}
                      >
                        <td className="pl-4 pr-1 py-2 align-middle">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              toggle(entry.id);
                            }}
                            aria-expanded={isOpen}
                            aria-label={`Details of ${entry.action}, entry ${entry.id}`}
                            className="flex text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
                          >
                            {isOpen ? (
                              <ChevronDown className="w-3.5 h-3.5" strokeWidth={1.75} />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                            )}
                          </button>
                        </td>
                        <td
                          className="px-2 py-2 align-middle text-[11px] tabular-nums text-[var(--color-ink-2)] sm:whitespace-nowrap"
                          title={formatRelativeTime(entry.ts)}
                        >
                          {formatTimestamp(entry.ts)}
                        </td>
                        <td className="px-2 sm:px-4 py-2 align-middle font-semibold text-[var(--color-ink)] break-all sm:whitespace-nowrap">
                          {entry.actor || 'system'}
                        </td>
                        <td className="px-2 sm:px-4 py-2 align-middle sm:whitespace-nowrap">
                          <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--radius-xs)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-inset)] text-[10px] font-semibold text-[var(--color-ink-2)] break-all">
                            {entry.action}
                          </span>
                          <span className="sm:hidden block mt-1">
                            <OutcomeBadge outcome={entry.outcome} />
                          </span>
                        </td>
                        <td
                          className="hidden sm:table-cell px-4 py-2 align-middle font-mono text-[11px] text-[var(--color-ink-2)] max-w-xs truncate"
                          title={entry.target || undefined}
                        >
                          {entry.target || '—'}
                        </td>
                        <td className="hidden sm:table-cell px-4 py-2 align-middle text-right whitespace-nowrap">
                          <OutcomeBadge outcome={entry.outcome} />
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[var(--color-paper-inset)]">
                          <td />
                          <td colSpan={5} className="px-2 py-3">
                            <EntryDetail entry={entry} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {entries.length === 0 && !error && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-[var(--color-muted)]">
                      {!loaded && 'Loading entries…'}
                      {loaded && (filter ? `No entries${about}.` : 'No entries yet.')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {entries.length > 0 && (!isAll || entries.length > PAGE) && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center text-[11px]">
              {olderError && (
                <p role="alert" className="mb-2 text-[var(--verdict-critical)]">
                  {olderError}
                </p>
              )}
              {isAll ? (
                <p ref={endRef} tabIndex={-1} className="text-[var(--color-muted)] outline-none">
                  All {total.toLocaleString()} entries are shown
                </p>
              ) : (
                <button
                  type="button"
                  onClick={() => void loadOlder()}
                  disabled={loadingOlder}
                  className="g-btn-secondary h-7 px-3 text-[11px]"
                >
                  {loadingOlder && <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />}
                  Load older entries
                </button>
              )}
            </div>
          )}
          <p role="status" className="sr-only">
            {olderNote}
          </p>
        </>
      )}
    </section>
  );
}
