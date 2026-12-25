import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronLeft, ChevronRight, Loader2, Plus, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import type {
  StorageFilter,
  StorageObject,
  StorageObjectList,
  StorageOverview,
  StorageVerdict,
} from '../api/types';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { STORE_KINDS, StoreDialog, intervalLabel } from '../components/StoreDialog';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { getVerdictMeta } from '../lib/verdict';

const PAGE_SIZE = 25;
/** How often to look at how far a scan is. */
const WATCH_MS = 2000;
/** And how often to see whether one began by itself. */
const IDLE_MS = 20_000;

const FILTERS: Array<{ id: StorageFilter; label: string }> = [
  { id: 'malicious', label: 'Malicious' },
  { id: 'spill', label: 'Data spill' },
  { id: 'suspicious', label: 'Suspicious' },
  { id: 'not-scanned', label: 'Not scanned' },
  { id: 'clean', label: 'Clean' },
  { id: 'put-away', label: 'Dealt with' },
];

const ACTIONS: Record<string, string> = {
  quarantined: 'In quarantine',
  deleted: 'Deleted',
  gone: 'Not there any more',
};

function verdictsOf(file: StorageObject): StorageVerdict[] {
  const found: StorageVerdict[] = [];
  if (file.verdict === 'malicious' || file.verdict === 'highly_malicious') found.push('malicious');
  if (file.is_spill) found.push('spill');
  if (found.length > 0) return found;
  if (file.verdict === null) return ['not-scanned'];
  return [file.verdict === 'suspicious' ? 'suspicious' : 'clean'];
}

function Badge({ verdict }: { verdict: StorageVerdict }) {
  const label = FILTERS.find((v) => v.id === verdict)?.label;
  const score = { malicious: 1000, spill: 500, suspicious: 100, 'not-scanned': 0, clean: -1 }[verdict];
  const meta = getVerdictMeta(score);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] px-2 py-1 text-xs font-medium whitespace-nowrap leading-none ${meta.badgeClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${meta.gutterClass}`} />
      {label}
    </span>
  );
}

const count = (n: number) => n.toLocaleString();
const files = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;

/** What a store is doing, or did last. */
function progressOf(store: StorageOverview): string {
  const run = store.run;
  if (store.is_running && run) return `Scanning: ${files(run.seen)} so far`;
  if (run?.is_stopped) return `Paused after ${files(run.seen)}. Nothing is scanned until somebody resumes it.`;
  const when = intervalLabel(store.interval_minutes);
  if (!run?.finished_at) return `${when} · Not scanned yet`;
  if (run.error) return `${when} · Last tried ${formatRelativeTime(run.finished_at)}`;
  const looked = `Last scanned ${formatRelativeTime(run.finished_at)}`;
  return `${when} · ${looked} · ${files(run.seen)}, ${count(run.scanned)} new or changed`;
}

/** Whether there is anything to say about the files of a store. */
const isKnown = (store: StorageOverview) =>
  store.files + store.withheld > 0 || Boolean(store.run?.finished_at && !store.run.error);

const problemsOf = (store: StorageOverview) => store.counts.malicious + store.counts.spill;

export function StoragePage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [stores, setStores] = useState<StorageOverview[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [filter, setFilter] = useState<StorageFilter | null>(null);
  const filesRef = useRef<HTMLDivElement>(null);
  const [editing, setEditing] = useState<StorageOverview | 'new' | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const { items } = await apiRequest<{ items: StorageOverview[] }>('/api/v4/storage');
      setStores(items);
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'The stores could not be loaded');
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const isRunning = stores?.some((store) => store.is_running) ?? false;
  useEffect(() => {
    const timer = window.setInterval(() => void load(), isRunning ? WATCH_MS : IDLE_MS);
    return () => window.clearInterval(timer);
  }, [isRunning, load]);

  const show = (store: StorageOverview, what: StorageFilter | null) => {
    setChosen(store.id);
    setFilter(what);
    // On a narrow screen, the files are far below.
    filesRef.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  };

  const act = async (what: () => Promise<unknown>, done: string, failed: string) => {
    setBusy(true);
    try {
      await what();
      toast.success(done);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : failed);
    } finally {
      setBusy(false);
      void load();
    }
  };
  const pathOf = (store: StorageOverview) => `/api/v4/storage/${encodeURIComponent(store.id)}`;

  const scan = (store: StorageOverview, how: string) => {
    setChosen(store.id);
    const begin = () => apiRequest<unknown>(`${pathOf(store)}/run${how}`, { method: 'POST' });
    return act(begin, `Scanning ${store.name}`, 'The scan could not be started');
  };

  const scanAll = async (store: StorageOverview) => {
    const isSure = await confirm({
      title: 'Scan every file again?',
      confirmLabel: 'Scan every file',
      variant: 'primary',
      message: (
        <>
          All files in <strong>{store.name}</strong> are read and scanned again, whether they changed or
          not. That can take long, and the cloud may charge for it.
        </>
      ),
    });
    if (isSure) await scan(store, '?full=true');
  };

  const stop = (store: StorageOverview) =>
    act(
      () => apiRequest<unknown>(`${pathOf(store)}/stop`, { method: 'POST' }),
      `${store.name} stops when the files in hand are done`,
      'The scan could not be stopped'
    );

  const remove = async (store: StorageOverview) => {
    const isSure = await confirm({
      title: 'Delete this store from Gantry?',
      confirmLabel: 'Delete store',
      message: (
        <>
          Gantry forgets <strong>{store.name}</strong> and what it found there. The files themselves and
          their tags stay.
        </>
      ),
    });
    if (!isSure) return;
    const forget = () => apiRequest<unknown>(pathOf(store), { method: 'DELETE' });
    await act(forget, `Deleted ${store.name}`, 'The store could not be deleted');
  };

  const worst = [...(stores ?? [])].sort((a, b) => problemsOf(b) - problemsOf(a))[0];
  const shown = stores?.find((store) => store.id === chosen) ?? worst ?? null;

  return (
    <div className="space-y-5">
      {confirmDialog}
      {editing && (
        <StoreDialog
          store={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(id) => {
            setChosen(id);
            void load();
          }}
        />
      )}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Storage
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-1">
            S3 buckets and Azure containers, scanned where they are for malware and for files whose
            marking is too high for the store.
          </p>
        </div>
        {isAdmin && (
          <button type="button" onClick={() => setEditing('new')} className="g-btn-primary shrink-0">
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Add store
          </button>
        )}
      </div>

      <section className="g-surface overflow-hidden" aria-label="Stores">
        {loadError && stores !== null && (
          <p
            role="alert"
            className="px-4 py-2 border-b border-[var(--color-rule)] text-[11px] text-[var(--verdict-critical)]"
          >
            This list may be out of date: {loadError}
          </p>
        )}
        {loadError && stores === null ? (
          <div
            role="alert"
            className="p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
          >
            <span>{loadError}</span>
            <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
              Try again
            </button>
          </div>
        ) : stores === null ? (
          <div className="p-6 flex justify-center text-[var(--color-muted)]">
            <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
          </div>
        ) : stores.length === 0 ? (
          <p className="px-6 py-10 text-center text-xs text-[var(--color-muted)]">
            {isAdmin
              ? 'No store yet. Add a bucket or container to find out what is in it.'
              : 'No store that you may see is scanned.'}
          </p>
        ) : (
          <ul className="divide-y divide-[var(--color-rule)]">
            {stores.map((store) => (
              <StoreRow
                key={store.id}
                store={store}
                isShown={store.id === shown?.id}
                isAdmin={isAdmin}
                busy={busy}
                onShow={(what) => show(store, what)}
                onScan={() => void scan(store, '')}
                onScanAll={() => void scanAll(store)}
                onStop={() => void stop(store)}
                onEdit={() => setEditing(store)}
                onDelete={() => void remove(store)}
              />
            ))}
          </ul>
        )}
      </section>

      <div ref={filesRef}>
        {shown && <StoreFiles key={shown.id} store={shown} filter={filter} onFilter={setFilter} />}
      </div>
    </div>
  );
}

function StoreRow({
  store,
  isShown,
  isAdmin,
  busy,
  onShow,
  onScan,
  onScanAll,
  onStop,
  onEdit,
  onDelete,
}: {
  store: StorageOverview;
  isShown: boolean;
  isAdmin: boolean;
  busy: boolean;
  onShow: (what: StorageFilter | null) => void;
  onScan: () => void;
  onScanAll: () => void;
  onStop: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const small = 'h-7 px-2.5 text-[11px]';
  return (
    <li
      className={`px-4 py-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-l-2 ${
        isShown
          ? 'border-l-[var(--color-accent)] bg-[var(--color-paper-inset)]'
          : 'border-l-transparent'
      }`}
    >
      <div className="min-w-0 flex-1 basis-80 space-y-1">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <button
            type="button"
            aria-pressed={isShown}
            title={`Show the files in ${store.name}`}
            onClick={() => onShow(null)}
            className="text-[13px] font-medium text-[var(--color-ink)] text-left underline decoration-[var(--color-rule-strong)] underline-offset-2 hover:decoration-[var(--color-ink)]"
          >
            {store.name}
          </button>
          <ClassificationBadge classification={store.classification} size="xs" />
        </div>
        <div
          className="text-[11px] text-[var(--color-muted)] truncate"
          title={`${store.bucket}/${store.path}`}
        >
          {store.kind === 's3' ? 'S3' : STORE_KINDS[store.kind].label}{' '}
          <span className="font-mono">
            {store.bucket}/{store.path}
          </span>
        </div>
        <div
          className={`text-[11px] tabular-nums ${
            store.run?.is_stopped && !store.is_running
              ? 'text-[var(--verdict-suspicious)]'
              : 'text-[var(--color-ink-2)]'
          }`}
        >
          {store.is_running && (
            <Loader2 className="inline w-3 h-3 mr-1 animate-spin" strokeWidth={1.75} aria-hidden />
          )}
          {progressOf(store)}
        </div>
        {store.run?.error && (
          <div className="text-[11px] text-[var(--verdict-critical)] break-words">
            The last scan failed: {store.run.error}
          </div>
        )}
      </div>
      <div className="flex items-start gap-4 text-[11px]">
        {(['malicious', 'spill', 'not-scanned'] as const).map((id) => (
          <Count
            key={id}
            label={FILTERS.find((f) => f.id === id)?.label ?? id}
            n={isKnown(store) ? store.counts[id] : null}
            isBad={id !== 'not-scanned'}
            where={store.name}
            onShow={() => onShow(id)}
          />
        ))}
      </div>
      {isAdmin && (
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy || store.is_running}
            onClick={onDelete}
            aria-label={`Delete ${store.name}`}
            className={`g-btn-ghost ${small}`}
          >
            Delete
          </button>
          <button
            type="button"
            disabled={busy || store.is_running}
            onClick={onScanAll}
            aria-label={`Scan every file in ${store.name} again`}
            className={`g-btn-ghost ${small}`}
          >
            Rescan everything
          </button>
          <button
            type="button"
            disabled={busy || store.is_running}
            onClick={onEdit}
            aria-label={`Edit ${store.name}`}
            className={`g-btn-secondary ${small}`}
          >
            Edit
          </button>
          {store.is_running ? (
            <button
              type="button"
              disabled={busy}
              onClick={onStop}
              aria-label={`Stop scanning ${store.name}`}
              className={`g-btn-secondary ${small}`}
            >
              Stop
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={onScan}
              aria-label={`Scan ${store.name}`}
              className={`g-btn-secondary ${small}`}
            >
              {store.run?.is_stopped ? 'Resume' : 'Scan now'}
            </button>
          )}
        </div>
      )}
    </li>
  );
}

/** How many files of a store are bad in one way. It leads to them. */
function Count({
  label,
  n,
  isBad,
  where,
  onShow,
}: {
  label: string;
  /** `null` if nobody knows. */
  n: number | null;
  isBad: boolean;
  where: string;
  onShow: () => void;
}) {
  const number = (
    <span
      className={`block text-[15px] font-semibold tabular-nums ${
        isBad && n ? 'text-[var(--verdict-critical)]' : 'text-[var(--color-ink)]'
      }`}
    >
      {n === null ? '–' : count(n)}
    </span>
  );
  const above = <span className="block text-[var(--color-muted)]">{label}</span>;
  if (!n) {
    return (
      <div className="sm:text-right" title={n === null ? 'Not known, because no scan has succeeded' : undefined}>
        {above}
        {number}
      </div>
    );
  }
  return (
    <button
      type="button"
      onClick={onShow}
      aria-label={`${label}: ${count(n)} in ${where}. Show them.`}
      className="text-left sm:text-right hover:underline"
    >
      {above}
      {number}
    </button>
  );
}

/** Why a list is empty. */
function nothingBecause(store: StorageOverview, isNarrowed: boolean): string {
  if (isNarrowed && store.files > 0) return 'No file fits this filter.';
  if (store.withheld > 0) return 'You may not see any of the files that were scanned.';
  if (store.run?.error) return 'The last scan failed, so nothing is known about the files.';
  if (store.is_running) return 'Files show up here as they are scanned.';
  return store.run?.finished_at ? 'There are no files in this place.' : 'Nothing was scanned here yet.';
}

function StoreFiles({
  store,
  filter,
  onFilter,
}: {
  store: StorageOverview;
  filter: StorageFilter | null;
  onFilter: (what: StorageFilter | null) => void;
}) {
  const [typed, setTyped] = useState('');
  const [text, setText] = useState('');
  const [offset, setOffset] = useState(0);
  const [list, setList] = useState<StorageObjectList | null>(null);
  const [error, setError] = useState<string | null>(null);

  const path = `/api/v4/storage/${encodeURIComponent(store.id)}/objects`;
  useEffect(() => {
    setOffset(0);
    setList(null);
  }, [filter, text]);
  // The list is out of date once the store has been looked at further.
  const state = `${store.updated_at} ${store.run?.number} ${store.run?.scanned} ${store.is_running}`;
  useEffect(() => {
    let isCurrent = true;
    const query = new URLSearchParams({ offset: String(offset), rows: String(PAGE_SIZE) });
    if (filter) query.set('verdict', filter);
    if (text) query.set('q', text);
    apiRequest<StorageObjectList>(`${path}?${query.toString()}`)
      .then((found) => {
        if (!isCurrent) return;
        setList(found);
        setError(null);
      })
      .catch((err: unknown) => {
        if (isCurrent) setError(err instanceof Error ? err.message : 'The files could not be loaded');
      });
    return () => {
      isCurrent = false;
    };
  }, [path, offset, filter, text, state]);

  const total = list?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="store-files">
      <div className="px-4 py-3 border-b border-[var(--color-rule)] flex flex-wrap items-center justify-between gap-3">
        <h2 id="store-files" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Files in {store.name}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <form
            role="search"
            onSubmit={(e) => {
              e.preventDefault();
              setText(typed.trim());
            }}
            className="relative w-56"
          >
            <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none" />
            <input
              type="search"
              value={typed}
              onChange={(e) => {
                setTyped(e.target.value);
                if (!e.target.value) setText('');
              }}
              aria-label="Find files by name"
              placeholder="Part of a name"
              className="g-input h-8 pl-8 text-xs"
            />
          </form>
          <div
            role="group"
            aria-label="Show files by verdict"
            className="inline-flex flex-wrap items-center rounded-[4px] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-0.5"
          >
            {[{ id: null, label: 'All', n: store.files }, ...FILTERS.map((f) => ({ ...f, n: store.counts[f.id] }))].map(
              ({ id, label, n }) => (
                <button
                  key={label}
                  type="button"
                  aria-pressed={filter === id}
                  onClick={() => onFilter(id)}
                  className={`px-2.5 py-1 rounded-[3px] text-xs font-medium whitespace-nowrap transition-[background-color,color] ${
                    filter === id
                      ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)]'
                      : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                  }`}
                >
                  {label} <span className="tabular-nums font-normal">{count(n)}</span>
                </button>
              )
            )}
          </div>
        </div>
      </div>

      {store.withheld > 0 && (
        <p className="px-4 py-2 border-b border-[var(--color-rule)] text-[11px] text-[var(--color-ink-2)]">
          {store.withheld === 1 ? '1 more file is' : `${count(store.withheld)} more files are`} marked
          higher than your clearance.
        </p>
      )}
      {error && (
        <p role="alert" className="px-4 py-3 text-xs text-[var(--verdict-critical)]">
          {error}
        </p>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border-collapse">
          <thead className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
            <tr>
              <th className="px-4 py-2.5 font-medium">Verdict</th>
              <th className="px-4 py-2.5 font-medium">File</th>
              <th className="hidden sm:table-cell px-4 py-2.5 font-medium">Marking</th>
              <th className="hidden md:table-cell px-4 py-2.5 font-medium text-right">Size</th>
              <th className="hidden md:table-cell px-4 py-2.5 font-medium text-right">Scanned</th>
              <th className="px-4 py-2.5 font-medium text-right">Report</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-rule)]">
            {(list?.items ?? []).map((file) => (
              <FileRow key={file.key} file={file} />
            ))}
            {(!list || list.items.length === 0) && !error && (
              <tr>
                <td colSpan={6} className="px-4 py-12 text-center text-[var(--color-muted)]">
                  {list ? (
                    nothingBecause(store, Boolean(filter || text))
                  ) : (
                    <Loader2 className="inline w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
                  )}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="flex items-center justify-between px-4 py-2.5 border-t border-[var(--color-rule)] text-xs">
        <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
          {list && `Page ${count(Math.floor(offset / PAGE_SIZE) + 1)} of ${count(pages)} (${files(total)})`}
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
  );
}

function FileRow({ file }: { file: StorageObject }) {
  const reasons = Object.values(file.heuristics).join(', ');
  const place = file.action ? ACTIONS[file.action] : null;
  return (
    <tr className="g-row-hover align-top">
      <td className="px-4 py-2">
        <div className="flex flex-col items-start gap-1">
          {verdictsOf(file).map((verdict) => (
            <Badge key={verdict} verdict={verdict} />
          ))}
        </div>
      </td>
      <td className="px-4 py-2.5 w-full">
        <div className="font-mono text-[var(--color-ink)] [overflow-wrap:anywhere] line-clamp-3" title={file.key}>
          {file.key}
        </div>
        {(place || reasons || file.detail) && (
          <div className="mt-0.5 text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]">
            {place && <span className="font-medium text-[var(--color-ink-2)]">{place}</span>}
            {[...(place ? [''] : []), reasons, file.detail]
              .filter((part, at) => part || (place && at === 0))
              .join(' · ')}
          </div>
        )}
        {file.marking && (
          <div className="sm:hidden mt-1">
            <ClassificationBadge classification={file.marking} size="xs" />
          </div>
        )}
      </td>
      <td className="hidden sm:table-cell px-4 py-2.5 whitespace-nowrap">
        {file.marking ? (
          <ClassificationBadge classification={file.marking} size="xs" />
        ) : (
          <span className="text-[var(--color-muted)]">None</span>
        )}
      </td>
      <td className="hidden md:table-cell px-4 py-2.5 text-right tabular-nums whitespace-nowrap text-[var(--color-ink-2)]">
        {file.size === null ? '' : bytesToSize(file.size)}
      </td>
      <td
        className="hidden md:table-cell px-4 py-2.5 text-right tabular-nums whitespace-nowrap text-[11px] text-[var(--color-muted)]"
        title={formatTimestamp(file.scanned_at)}
      >
        {formatRelativeTime(file.scanned_at)}
      </td>
      <td className="px-4 py-2.5 text-right whitespace-nowrap">
        {file.sid ? (
          <Link
            to={`/submission/${file.sid}`}
            aria-label={`Report on ${file.key}`}
            className="font-medium text-[var(--color-accent)] hover:underline"
          >
            Open
          </Link>
        ) : (
          file.is_spill && (
            <span
              className="text-[11px] text-[var(--color-muted)]"
              title="Gantry keeps no copy of a spilled file, because that would be another spill."
            >
              No copy kept
            </span>
          )
        )}
      </td>
    </tr>
  );
}
