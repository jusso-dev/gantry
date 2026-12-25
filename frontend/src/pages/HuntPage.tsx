import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, RefObject } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { ChevronRight, Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Hunt, HuntAndMatches, HuntMatch, WentOut } from '../api/types';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { Field, FormError } from '../components/Field';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { keepHuntDraft, readHuntDraft } from '../lib/huntDraft';
import type { RuleHandover, SignatureDraft } from '../lib/huntDraft';
import { TRANSFER_ROLES, hasRole } from '../lib/roles';

/** How often to look at how far a hunt is. */
const WATCH_MS = 1000;
/** Matches that are shown without asking for more, and with each click. */
const PAGE_SIZE = 25;
const NEXT_PAGE = 100;
const LONGEST = 3650;

const DAYS: Array<{ days: number; label: string }> = [
  { days: 7, label: 'Last 7 days' },
  { days: 30, label: 'Last 30 days' },
  { days: 90, label: 'Last 90 days' },
  { days: 365, label: 'Last year' },
  { days: LONGEST, label: 'All that are stored' },
];

const EXAMPLE = `rule Beacon_Host {
    strings:
        $host = "updates.example.com" nocase ascii wide
    condition:
        $host
}`;

const count = (n: number) => n.toLocaleString();
const files = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;
const period = (days: number) =>
  days >= LONGEST ? '' : days === 365 ? ' from the last year' : ` from the last ${days} days`;

/** How a hunt went, in a few words. */
function stateOf(hunt: Hunt): string {
  const matches = `${count(hunt.found)} ${hunt.found === 1 ? 'match' : 'matches'}`;
  if (hunt.is_running) return `Searching, ${matches} so far`;
  if (hunt.error) return `Failed, ${matches}`;
  if (hunt.is_stopped) return `Stopped, ${matches}`;
  if (!hunt.finished_at) return `Cut short, ${matches}`;
  const isPartial = hunt.is_capped || hunt.gone + hunt.unread + hunt.unsure > 0;
  return (hunt.found === 0 ? 'No match' : matches) + (isPartial ? ', not all searched' : '');
}

export function HuntPage() {
  const { user } = useAuth();
  const username = user?.username ?? '';
  const isAdmin = Boolean(user?.is_admin);
  const isReviewer = isAdmin || TRANSFER_ROLES.some(({ role }) => hasRole(user?.roles, role));
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [searchParams, setSearchParams] = useSearchParams();
  const chosen = searchParams.get('id');

  // The Signatures page can hand over rules. Else what was typed before is still there.
  const handedOver = useLocation().state as RuleHandover | null;
  const [draft, setDraft] = useState(() => {
    const kept = readHuntDraft(username);
    const { rule, signature } = handedOver ?? kept;
    return { rule: rule ?? '', signature, days: kept.days ?? 30 };
  });
  useEffect(() => keepHuntDraft(username, draft), [username, draft]);
  // Else a reload would bring back the rules as they were handed over, in place of what was typed since.
  const navigate = useNavigate();
  useEffect(() => {
    if (handedOver) navigate({ search: window.location.search }, { replace: true, state: null });
  }, [handedOver, navigate]);

  const [startError, setStartError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [isMine, setIsMine] = useState(true);
  const [hunts, setHunts] = useState<Hunt[] | null>(null);
  const [shown, setShown] = useState<HuntAndMatches | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const resultTitle = useRef<HTMLHeadingElement>(null);
  /** The hunt to go to once it is there. */
  const goTo = useRef<string | null>(null);

  const id = chosen ?? hunts?.[0]?.id ?? null;
  const wanted = useRef(id);
  useEffect(() => {
    wanted.current = id;
  }, [id]);

  const load = useCallback(async () => {
    try {
      const { items } = await apiRequest<{ items: Hunt[] }>(`/api/v4/hunt${isMine ? '?mine=true' : ''}`);
      setHunts(items);
      if (id) {
        const hunt = await apiRequest<HuntAndMatches>(`/api/v4/hunt/${encodeURIComponent(id)}`);
        // Somebody may have gone on to another one in the meantime.
        if (wanted.current !== id) return;
        setShown(hunt);
      }
      setLoadError(null);
    } catch (err) {
      if (wanted.current !== id) return;
      setLoadError(err instanceof Error ? err.message : 'The hunts could not be loaded');
    }
  }, [id, isMine]);
  useEffect(() => {
    void load();
  }, [load]);

  const isShown = shown !== null && shown.id === id;
  const isRunning = (hunts?.some((hunt) => hunt.is_running) ?? false) || Boolean(isShown && shown.is_running);
  useEffect(() => {
    if (!isRunning) return undefined;
    const timer = window.setInterval(() => void load(), WATCH_MS);
    return () => window.clearInterval(timer);
  }, [isRunning, load]);

  useEffect(() => {
    if (!isShown || goTo.current !== shown.id) return;
    goTo.current = null;
    resultTitle.current?.focus({ preventScroll: true });
    resultTitle.current?.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }, [isShown, shown]);

  const show = (hunt: string) => {
    goTo.current = hunt;
    setSearchParams({ id: hunt });
    if (isShown && shown.id === hunt) setShown({ ...shown });
  };

  const start = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setStartError(null);
    try {
      const body = { rule: draft.rule, days: draft.days };
      const hunt = await apiRequest<Hunt>('/api/v4/hunt', { method: 'POST', body });
      setHunts((all) => [hunt, ...(all ?? [])]);
      show(hunt.id);
    } catch (err) {
      setStartError(err instanceof Error ? err.message : 'The hunt could not be started');
    } finally {
      setBusy(false);
    }
  };

  const stop = async (hunt: Hunt) => {
    // The button is gone when the hunt is over.
    resultTitle.current?.focus({ preventScroll: true });
    try {
      await apiRequest<unknown>(`/api/v4/hunt/${encodeURIComponent(hunt.id)}/stop`, { method: 'POST' });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The hunt could not be stopped');
    }
    void load();
  };

  const remove = async (hunt: Hunt) => {
    const isSure = await confirm({
      title: 'Delete this hunt?',
      confirmLabel: 'Delete hunt',
      message: (
        <>
          Gantry forgets the hunt for <strong>{hunt.name}</strong> and what it found. The files stay.
        </>
      ),
    });
    if (!isSure) return;
    try {
      await apiRequest<unknown>(`/api/v4/hunt/${encodeURIComponent(hunt.id)}`, { method: 'DELETE' });
      setShown(null);
      setHunts((all) => all?.filter((other) => other.id !== hunt.id) ?? null);
      setSearchParams({});
      title.current?.focus();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The hunt could not be deleted');
    }
  };

  const edit = async (hunt: Hunt) => {
    if (draft.rule.trim() && draft.rule !== hunt.rule) {
      const isSure = await confirm({
        title: 'Replace the rules that you typed?',
        confirmLabel: 'Replace them',
        variant: 'primary',
        message: 'The rules of this hunt take the place of those in the form.',
      });
      if (!isSure) return;
    }
    const days = DAYS.some((choice) => choice.days === hunt.days) ? hunt.days : draft.days;
    setDraft({ rule: hunt.rule, signature: draft.rule === hunt.rule ? draft.signature : undefined, days });
    setStartError(null);
    editor.current?.focus();
  };

  return (
    <div className="space-y-5">
      {confirmDialog}
      <div>
        <h1
          ref={title}
          tabIndex={-1}
          className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight outline-none"
        >
          Hunt
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-1">
          Try YARA rules on the files that Gantry still has, from submissions and transfers.
        </p>
      </div>

      <section className="g-surface overflow-hidden" aria-labelledby="new-hunt">
        <div className="g-panel-header">
          <h2 id="new-hunt" className="text-[13px] font-semibold text-[var(--color-ink)]">
            New hunt
          </h2>
          {!draft.rule && (
            <button
              type="button"
              onClick={() => {
                setDraft({ ...draft, rule: EXAMPLE, signature: undefined });
                editor.current?.focus();
              }}
              className="g-btn-ghost h-7 px-2.5 text-[11px]"
            >
              Insert an example
            </button>
          )}
        </div>
        <form onSubmit={(e) => void start(e)} className="p-4 space-y-3">
          <Field label="YARA rules" hint="A hunt blocks nothing, and does not save the rules as signatures.">
            <textarea
              ref={editor}
              required
              rows={9}
              spellCheck={false}
              value={draft.rule}
              onChange={(e) => setDraft({ ...draft, rule: e.target.value })}
              className="g-textarea font-mono text-xs leading-5"
            />
          </Field>
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Files">
              <select
                value={draft.days}
                onChange={(e) => setDraft({ ...draft, days: Number(e.target.value) })}
                className="g-input w-auto"
              >
                {DAYS.map((choice) => (
                  <option key={choice.days} value={choice.days}>
                    {choice.label}
                  </option>
                ))}
              </select>
            </Field>
            <button type="submit" disabled={busy} className="g-btn-primary">
              {busy ? 'Starting…' : 'Start hunt'}
            </button>
          </div>
          <FormError>{startError}</FormError>
        </form>
      </section>

      {loadError && (
        <div
          role="alert"
          className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
        >
          <span>{hunts ? `This page may be out of date: ${loadError}` : loadError}</span>
          <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      )}

      {id && !isShown && !loadError && (
        <div className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
        </div>
      )}
      {isShown && (
        <Results
          key={shown.id}
          hunt={shown}
          title={resultTitle}
          isAdmin={isAdmin}
          isReviewer={isReviewer}
          isOwn={shown.by === username}
          isOtherRule={draft.rule.trim() !== '' && draft.rule !== shown.rule}
          signature={draft.rule === shown.rule ? draft.signature : undefined}
          onStop={() => void stop(shown)}
          onEdit={() => void edit(shown)}
          onDelete={() => void remove(shown)}
        />
      )}

      {hunts && (hunts.length > 1 || isAdmin) && (
        <section className="g-surface overflow-hidden" aria-labelledby="hunts">
          <div className="g-panel-header flex-wrap">
            <div>
              <h2 id="hunts" className="text-[13px] font-semibold text-[var(--color-ink)]">
                Latest hunts
              </h2>
              <p className="text-[11px] text-[var(--color-muted)]">
                Up to 50. Gantry forgets a hunt after 30 days.
              </p>
            </div>
            {isAdmin && (
              <select
                aria-label="Whose hunts"
                value={isMine ? 'mine' : 'all'}
                onChange={(e) => setIsMine(e.target.value === 'mine')}
                className="g-input h-8 w-auto text-xs"
              >
                <option value="mine">My hunts</option>
                <option value="all">Everybody’s hunts</option>
              </select>
            )}
          </div>
          {hunts.length === 0 && (
            <p className="px-6 py-6 text-center text-xs text-[var(--color-muted)]">No hunt yet.</p>
          )}
          <ul className="divide-y divide-[var(--color-rule)]">
            {hunts.map((hunt) => (
              <li key={hunt.id}>
                <button
                  type="button"
                  onClick={() => show(hunt.id)}
                  aria-current={hunt.id === id ? 'true' : undefined}
                  className="w-full px-4 py-2.5 flex items-center gap-3 text-left cursor-pointer g-row-hover aria-[current]:bg-[var(--color-paper-inset)]"
                >
                  <span className="min-w-0 flex-1">
                    <span className="block text-xs font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                      {hunt.name}
                    </span>
                    <span className="block text-[11px] text-[var(--color-muted)]">
                      {formatRelativeTime(hunt.started_at)}
                      {!isMine && `, by ${hunt.by}`}
                    </span>
                  </span>
                  <span
                    className={`text-xs text-right tabular-nums ${
                      hunt.found > 0 ? 'font-medium text-[var(--color-ink)]' : 'text-[var(--color-muted)]'
                    }`}
                  >
                    {stateOf(hunt)}
                  </span>
                  <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" strokeWidth={1.75} />
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

/** What came out, in a sentence that does not promise more than was looked at. */
function outcomeOf(hunt: Hunt): string {
  const { found, seen } = hunt;
  const searched = seen - hunt.gone - hunt.unread;
  const when = period(hunt.days);
  if (hunt.is_running) {
    if (hunt.files === 0) return 'Starting…';
    return `Searched ${count(seen)} of ${files(hunt.files)}, ${count(found)} ${found === 1 ? 'matches' : 'match'} so far.`;
  }
  const progress = `after ${count(seen)} of ${files(hunt.files)}. `;
  const cut = hunt.error
    ? `The hunt failed ${progress}`
    : hunt.is_stopped
      ? `Stopped ${progress}`
      : hunt.finished_at
        ? ''
        : `Gantry was restarted before the hunt was over, ${progress}`;
  if (searched <= 0) {
    if (cut) return cut;
    return hunt.files === 0
      ? `Gantry has no file${when} to search.`
      : `None of the ${files(hunt.files)}${when} could be searched.`;
  }
  if (found === 0) return `${cut}None of the ${files(searched)}${cut ? '' : when} matches.`;
  return `${cut}${count(found)} of ${files(searched)}${cut ? '' : when} ${found === 1 ? 'matches' : 'match'}.`;
}

/** What was not looked at, so that nobody takes it for clean. */
function limitsOf(hunt: HuntAndMatches): string[] {
  const limits = [];
  if (hunt.is_capped) limits.push('There are more files. Only the latest were searched.');
  if (hunt.unread > 0) {
    limits.push(`${files(hunt.unread)} could not be searched, because of the size or damage.`);
  }
  if (hunt.unsure > 0) {
    limits.push(
      `${files(hunt.unsure)} could only be searched in part, because of the size, a password, or the time it takes.`
    );
  }
  if (hunt.gone > 0) {
    limits.push(`${files(hunt.gone)} could not be searched, because Gantry does not have the contents any more.`);
  }
  if (hunt.withheld > 0) limits.push(`You may not see ${count(hunt.withheld)} of the matches.`);
  const listed = hunt.items.length + hunt.withheld;
  if (hunt.found > listed) limits.push(`Only the latest ${count(listed)} matches are listed.`);
  return limits;
}

function Results({
  hunt,
  title,
  isAdmin,
  isReviewer,
  isOwn,
  isOtherRule,
  signature,
  onStop,
  onEdit,
  onDelete,
}: {
  hunt: HuntAndMatches;
  title: RefObject<HTMLHeadingElement | null>;
  isAdmin: boolean;
  isReviewer: boolean;
  isOwn: boolean;
  /** Whether the form has other rules by now. */
  isOtherRule: boolean;
  /** The signature that the rules are from. */
  signature?: SignatureDraft;
  onStop: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const navigate = useNavigate();
  const [most, setMost] = useState(PAGE_SIZE);
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    // The button moved away, or is gone.
    if (most > PAGE_SIZE) (list.current?.children[most - NEXT_PAGE] as HTMLElement | undefined)?.focus();
  }, [most]);

  const limits = limitsOf(hunt);
  const share = hunt.files > 0 ? hunt.seen / hunt.files : 0;
  const isOneRule = !hunt.name.includes(', ');
  const save = () => {
    const fields = signature ?? { id: null, name: hunt.name, source: 'custom', status: 'DEPLOYED', description: '' };
    navigate('/manage/signatures', { state: { rule: hunt.rule, signature: fields } satisfies RuleHandover });
  };
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="hunt-title">
      <div className="g-panel-header flex-wrap">
        <div className="min-w-0">
          <h2
            id="hunt-title"
            ref={title}
            tabIndex={-1}
            className="text-[13px] font-semibold text-[var(--color-ink)] [overflow-wrap:anywhere] scroll-mt-20 outline-none"
          >
            {hunt.name}
          </h2>
          <p className="text-[11px] text-[var(--color-muted)]" title={formatTimestamp(hunt.started_at)}>
            Started {formatRelativeTime(hunt.started_at)}
            {!isOwn && ` by ${hunt.by}`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {hunt.is_running ? (
            <button type="button" onClick={onStop} className="g-btn-secondary h-7 px-2.5 text-[11px]">
              Stop
            </button>
          ) : (
            <>
              {hunt.items.length > 0 && (
                <CopyButton
                  value={hunt.items.map((item) => item.sha256).join('\n')}
                  label="Copy hashes"
                  className="g-btn-secondary h-7 px-2.5 text-[11px]"
                />
              )}
              <button type="button" onClick={onEdit} className="g-btn-secondary h-7 px-2.5 text-[11px]">
                Edit and hunt again
              </button>
              {isAdmin && (
                <button type="button" onClick={save} className="g-btn-secondary h-7 px-2.5 text-[11px]">
                  {signature?.id ? 'Update the signature' : 'Save as signature'}
                </button>
              )}
              <button type="button" onClick={onDelete} className="g-btn-ghost h-7 px-2.5 text-[11px]">
                Delete
              </button>
            </>
          )}
        </div>
      </div>

      {/* The numbers change each second, and nobody wants to hear all of them. */}
      <p role="status" className="sr-only">
        {hunt.is_running ? 'Searching' : outcomeOf(hunt)}
      </p>
      <div className="px-4 py-3 space-y-1.5 text-xs">
        {isOtherRule && (
          <p className="text-[var(--color-muted)]">This is an earlier hunt. It used other rules than the form has now.</p>
        )}
        <p className="font-medium text-[var(--color-ink)] tabular-nums">{outcomeOf(hunt)}</p>
        {hunt.is_running && (
          <div className="h-1 rounded-full bg-[var(--color-paper-3)] overflow-hidden" aria-hidden="true">
            <div className="h-full bg-[var(--color-accent)]" style={{ width: `${share * 100}%` }} />
          </div>
        )}
        {hunt.error && <p className="text-[var(--verdict-critical)] [overflow-wrap:anywhere]">{hunt.error}</p>}
        {limits.map((limit) => (
          <p key={limit} className="text-[var(--verdict-suspicious)]">
            {limit}
          </p>
        ))}
        <p className="text-[var(--color-ink-2)]">
          {!isOwn
            ? `Only files that ${hunt.by} may see are searched.`
            : isReviewer
              ? 'Only files within your clearance are searched.'
              : 'Only files within your clearance are searched, and of transfers only your own. An approver or auditor can search the others, and see whether a file went out.'}
        </p>
      </div>

      {hunt.items.length > 0 && (
        <ul ref={list} className="border-t border-[var(--color-rule)] divide-y divide-[var(--color-rule)]">
          {hunt.items.slice(0, most).map((item) => (
            <Match key={item.sha256} item={item} isOneRule={isOneRule} />
          ))}
        </ul>
      )}
      {hunt.items.length > most && (
        <div className="px-4 py-2.5 border-t border-[var(--color-rule)]">
          <button
            type="button"
            onClick={() => setMost(most + NEXT_PAGE)}
            className="g-btn-secondary h-7 px-2.5 text-[11px]"
          >
            Show more ({count(hunt.items.length - most)} left)
          </button>
        </div>
      )}
      <details className="border-t border-[var(--color-rule)]">
        <summary className="px-4 py-2.5 cursor-pointer text-[11px] font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)]">
          The rules
        </summary>
        <pre
          tabIndex={0}
          aria-label="The rules of this hunt"
          className="px-4 pb-3 text-[11px] leading-5 font-mono text-[var(--color-ink-2)] overflow-x-auto"
        >
          {hunt.rule}
        </pre>
      </details>
    </section>
  );
}

const TRANSFER_STATES: Record<string, string> = {
  pending_review: 'held for review',
  approved_released: 'released',
  rejected: 'rejected',
  remediated: 'remediated',
  expired: 'expired',
};

const times = (n: number) => (n === 1 ? 'once' : `${count(n)} times`);

function HowItWentOut({ went }: { went: WentOut }) {
  if (went.with_it + went.unknown === 0) {
    if (went.without_it === 0) return null;
    return <p className="text-xs text-[var(--color-ink-2)]">Only cleaned copies went out, without this file.</p>;
  }
  const isBad = went.with_it > 0;
  return (
    <p className={`text-xs font-medium ${isBad ? 'text-[var(--verdict-critical)]' : 'text-[var(--verdict-suspicious)]'}`}>
      {isBad
        ? `It went out ${times(went.with_it)}.`
        : `A changed copy went out ${times(went.unknown)}, and it is not known what is in it.`}{' '}
      <Link to={`/look-back?check=${went.sha256}#check-hashes`} className="underline underline-offset-2">
        See who got it
      </Link>
    </p>
  );
}

function Match({ item, isOneRule }: { item: HuntMatch; isOneRule: boolean }) {
  const page = item.sid
    ? `/submission/${encodeURIComponent(item.sid)}/${item.sha256}`
    : item.transfer_id && item.transfer_status
      ? `/transfers?id=${encodeURIComponent(item.transfer_id)}`
      : null;
  const state = item.transfer_status && (TRANSFER_STATES[item.transfer_status] ?? item.transfer_status);
  return (
    <li tabIndex={-1} className="px-4 py-3 space-y-1.5 outline-none focus-visible:bg-[var(--color-paper-inset)]">
      <h3 className="text-xs font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
        {page ? (
          <Link
            to={page}
            className="underline decoration-[var(--color-rule)] underline-offset-2 hover:decoration-current"
          >
            {item.name}
          </Link>
        ) : (
          item.name
        )}
      </h3>
      {item.went_out && <HowItWentOut went={item.went_out} />}
      {item.rules.map((rule, at) => (
        <div key={at} className="text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
          {(!isOneRule || rule.inside) && (
            <p>
              {!isOneRule && <span className="font-medium">{rule.name}</span>}
              {rule.inside && `${isOneRule ? 'In' : ' in'} ${rule.inside}`}
            </p>
          )}
          {rule.strings.length > 0 && (
            <ul className="space-y-0.5 font-mono text-[11px]">
              {rule.strings.map((string) => (
                <li key={`${string.id}-${string.offset}`}>
                  <span className="text-[var(--color-muted)]">
                    {string.id} at {count(string.offset)}:
                  </span>{' '}
                  <span className="text-[var(--color-muted)]">{string.before}</span>
                  <mark className="bg-transparent font-semibold text-[var(--color-ink)]">{string.snippet}</mark>
                  <span className="text-[var(--color-muted)]">{string.after}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[var(--color-muted)]">
        <ClassificationBadge classification={item.classification} size="xs" />
        <span>{bytesToSize(item.size)}</span>
        <span title={formatTimestamp(item.at)}>
          {item.transfer_id ? `Transfer${state ? `, ${state}` : ''},` : 'Submitted'} {formatRelativeTime(item.at)}
        </span>
        <span className="font-mono" title={item.sha256}>
          SHA-256 {item.sha256.slice(0, 12)}…
        </span>
      </p>
    </li>
  );
}
