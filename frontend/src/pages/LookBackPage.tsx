import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type {
  LookBackAnswer,
  LookBackFinding,
  LookBackOverview,
  LookBackRecord,
  Passage,
  Receiver,
  WhoGotIt,
} from '../api/types';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { CopyButton } from '../components/CopyButton';
import { Field, FormError } from '../components/Field';
import { Modal } from '../components/Modal';
import { useToast } from '../context/ToastContext';
import { FINDINGS_CHANGED_EVENT } from '../hooks/useOpenFindings';
import { formatRelativeTime, formatTimestamp } from '../lib/format';

/** How often to see whether something new was found. */
const REFRESH_MS = 30_000;
/** More than this and the list can be narrowed. */
const MANY = 5;
/** Receivers and deliveries that are shown without asking for them. */
const MOST_NAMES = 5;
const MOST_ROWS = 3;

const CHANNELS: Record<string, string> = {
  transfer: 'Transfer',
  mail: 'Mail',
  web: 'Web',
  share: 'Share',
};

/** What the file is called. One that somebody only asks about need not be malicious. */
type Called = 'malicious file' | 'file';

const whatTheyGot = (called: Called): Record<Passage['received'], string> => ({
  as_it_was: `The ${called}`,
  still_inside: `A copy that still has the ${called} in it`,
  unknown: 'A copy, and it is not known what is in it',
  cleaned: `A cleaned copy without the ${called}`,
});

type Outcome = 'got-it' | 'unknown' | 'cleaned';

const OUTCOMES: Array<{ id: Outcome; label: string }> = [
  { id: 'got-it', label: 'Somebody got it' },
  { id: 'unknown', label: 'Not known' },
  { id: 'cleaned', label: 'Only cleaned copies' },
];

const gotIt = (r: Receiver) => r.received === 'as_it_was' || r.received === 'still_inside';

/** The worst that can have happened. Nothing on record is not a reason to be calm. */
function outcomeOf(who: WhoGotIt): Outcome {
  if (who.receivers.some(gotIt)) return 'got-it';
  const isSure = who.receivers.length > 0 && who.withheld === 0;
  return isSure && who.receivers.every((r) => r.received === 'cleaned') ? 'cleaned' : 'unknown';
}

const byOutcome = (a: WhoGotIt, b: WhoGotIt) => {
  const rank = (who: WhoGotIt) => OUTCOMES.findIndex((o) => o.id === outcomeOf(who));
  return rank(a) - rank(b);
};

const plural = (n: number, one: string, many: string) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

const dateOf = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' });

function names(receivers: Receiver[]): string {
  const shown = receivers
    .slice(0, MOST_NAMES)
    .map((r) => (r.times > 1 ? `${r.name} (${r.times.toLocaleString()} times)` : r.name));
  const more = receivers.length - shown.length;
  return shown.join(', ') + (more > 0 ? `, and ${more.toLocaleString()} more` : '');
}

/** What to send to those who got the file. */
function detailsOf(finding: LookBackFinding): string {
  const isInside = finding.sha256 !== finding.outer_sha256;
  const lines = [
    `${finding.name}${isInside ? `, in ${finding.outer_name},` : ''} is malicious.`,
    finding.why,
    '',
    `SHA-256 of ${finding.name}: ${finding.sha256}`,
    ...(isInside ? [`SHA-256 of ${finding.outer_name}: ${finding.outer_sha256}`] : []),
    '',
    'It went out:',
    ...finding.passages.map(
      (p) =>
        `- ${formatTimestamp(p.at)}, from ${p.sender} to ${p.receiver || 'somebody'} (${
          CHANNELS[p.channel] ?? p.channel
        }${p.transfer_id ? ` ${p.transfer_id}` : ''}): ${whatTheyGot('malicious file')[p.received]}`
    ),
  ];
  const more = finding.times - finding.passages.length;
  if (more > 0) lines.push(`- and ${plural(more, 'more time', 'more times')}`);
  return lines.join('\n');
}

export function LookBackPage() {
  const [overview, setOverview] = useState<LookBackOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reviewing, setReviewing] = useState<LookBackFinding | null>(null);
  const [filter, setFilter] = useState<Outcome | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  const load = useCallback(async () => {
    try {
      setOverview(await apiRequest<LookBackOverview>('/api/v4/look-back'));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The findings could not be loaded');
    }
  }, []);
  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const open = (overview?.items.filter((item) => !item.is_closed) ?? []).sort(byOutcome);
  const closed = overview?.items.filter((item) => item.is_closed) ?? [];
  const shown = open.filter((item) => !filter || outcomeOf(item) === filter);

  return (
    <div className="space-y-5">
      {reviewing && (
        <ReviewDialog
          finding={reviewing}
          onClose={() => setReviewing(null)}
          onSaved={async () => {
            await load();
            // The button that opened the dialog has moved to the other list.
            heading.current?.focus();
          }}
        />
      )}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">
            Look back
          </h1>
          <p className="text-xs text-[var(--color-muted)] mt-1">
            Files that went out through Gantry, and became known as malicious later.{' '}
            {overview && <Watching record={overview.record} />}
          </p>
        </div>
        <a href="#check-hashes" className="g-btn-secondary shrink-0">
          Check hashes
        </a>
      </div>

      {error && (
        <div
          role="alert"
          className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
        >
          <span>{overview ? `This page may be out of date: ${error}` : error}</span>
          <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      )}
      {!overview && !error && (
        <div className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
        </div>
      )}
      <p role="status" className="sr-only">
        {overview && plural(open.length, 'finding to deal with', 'findings to deal with')}
      </p>

      {overview && (
        <section className="g-surface overflow-hidden" aria-labelledby="open-findings">
          <div className="g-panel-header flex-wrap">
            <h2
              id="open-findings"
              ref={heading}
              tabIndex={-1}
              className="text-[13px] font-semibold text-[var(--color-ink)] outline-none"
            >
              {open.length > 0 ? `To deal with (${open.length.toLocaleString()})` : 'To deal with'}
            </h2>
            {open.length > MANY && (
              <select
                aria-label="Show findings by what happened"
                value={filter ?? ''}
                onChange={(e) => setFilter((e.target.value || null) as Outcome | null)}
                className="g-input h-8 w-auto text-xs"
              >
                <option value="">All of them</option>
                {OUTCOMES.map(({ id, label }) => (
                  <option key={id} value={id}>
                    {label} ({open.filter((item) => outcomeOf(item) === id).length})
                  </option>
                ))}
              </select>
            )}
          </div>
          {shown.length === 0 ? (
            <p className="px-6 py-8 text-center text-xs text-[var(--color-muted)]">
              {open.length > 0 ? 'No finding fits this filter.' : <WhyEmpty overview={overview} dealtWith={closed.length} />}
            </p>
          ) : (
            <ul className="divide-y divide-[var(--color-rule)]">
              {shown.map((finding) => (
                <Finding key={finding.id} finding={finding} onReview={() => setReviewing(finding)} />
              ))}
            </ul>
          )}
          {open.length > 0 && overview.withheld_open > 0 && (
            <p className="px-4 py-2 border-t border-[var(--color-rule)] text-[11px] text-[var(--color-ink-2)]">
              {overview.withheld_open === 1
                ? '1 more finding needs'
                : `${overview.withheld_open.toLocaleString()} more findings need`}{' '}
              somebody with a higher clearance than yours.
            </p>
          )}
        </section>
      )}

      {overview && <CheckHashes />}

      {closed.length > 0 && (
        <details className="g-surface overflow-hidden">
          <summary className="g-panel-header cursor-pointer text-[13px] font-semibold text-[var(--color-ink)]">
            Dealt with ({closed.length.toLocaleString()})
          </summary>
          <ul className="divide-y divide-[var(--color-rule)]">
            {closed.map((finding) => (
              <Finding key={finding.id} finding={finding} onReview={() => setReviewing(finding)} />
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

function Watching({ record }: { record: LookBackRecord }) {
  if (record.days === 0 || !record.since) return null;
  const kept = plural(record.days, 'day', 'days');
  return (
    <span className="tabular-nums">
      Gantry remembers {plural(record.passages, 'delivery', 'deliveries')} since {dateOf(record.since)}, each
      for {kept}.
    </span>
  );
}

/** Why there is nothing to deal with, without a word that it cannot stand by. */
function WhyEmpty({ overview, dealtWith }: { overview: LookBackOverview; dealtWith: number }): ReactNode {
  const { record, withheld_open: withheld } = overview;
  if (withheld > 0) {
    const what = withheld === 1 ? '1 finding needs' : `${withheld.toLocaleString()} findings need`;
    return `Nothing that you may see. ${what} somebody with a higher clearance than yours.`;
  }
  if (record.days === 0) {
    return 'Gantry is set to remember nothing (GANTRY_LOOK_BACK_DAYS is 0), so it cannot tell.';
  }
  if (dealtWith > 0) {
    return dealtWith === 1 ? 'The only finding is dealt with.' : `All ${dealtWith.toLocaleString()} findings are dealt with.`;
  }
  if (record.passages === 0) return 'No file has gone out yet since Gantry keeps track of them.';
  return 'None of the files on record is known to be malicious.';
}

/** What happened, in one or two sentences. */
function Outcomes({ who, called = 'malicious file' }: { who: WhoGotIt; called?: Called }) {
  const of = (wanted: (r: Receiver) => boolean) => who.receivers.filter(wanted);
  const bad = of(gotIt);
  const unknown = of((r) => r.received === 'unknown');
  const cleaned = of((r) => r.received === 'cleaned');
  return (
    <div className="space-y-0.5 text-xs [overflow-wrap:anywhere]">
      {bad.length > 0 && (
        <p className="font-medium text-[var(--verdict-critical)]">
          {plural(bad.length, 'receiver', 'receivers')} got the {called}: {names(bad)}
        </p>
      )}
      {unknown.length > 0 && (
        <p className="font-medium text-[var(--verdict-suspicious)]">
          It is not known what {plural(unknown.length, 'receiver', 'receivers')} got: {names(unknown)}
        </p>
      )}
      {cleaned.length > 0 && (
        <p className="text-[var(--color-ink-2)]">
          {bad.length + unknown.length === 0 ? 'Only cleaned copies went out, to' : 'Cleaned copies went to'}{' '}
          {names(cleaned)}
        </p>
      )}
      {who.receivers.length === 0 && who.withheld === 0 && (
        <p className="font-medium text-[var(--verdict-suspicious)]">
          Who got it is not on record any more.
        </p>
      )}
      {who.withheld > 0 && (
        <p className="font-medium text-[var(--verdict-suspicious)]">
          {plural(who.withheld, 'delivery is', 'deliveries are')} marked higher than your clearance.
        </p>
      )}
    </div>
  );
}

function Finding({ finding, onReview }: { finding: LookBackFinding; onReview: () => void }) {
  const isInside = finding.sha256 !== finding.outer_sha256;
  return (
    <li className="px-4 py-3.5 space-y-2.5">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1 basis-80 space-y-1">
          <h3 className="text-[13px] font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
            {finding.name}
            {isInside && (
              <span className="font-normal text-[var(--color-ink-2)]"> in {finding.outer_name}</span>
            )}
          </h3>
          <Outcomes who={finding} />
          <p className="text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{finding.why}</p>
          <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-[var(--color-muted)]">
            <ClassificationBadge classification={finding.classification} size="xs" />
            <span title={formatTimestamp(finding.found_at)}>
              Found {formatRelativeTime(finding.found_at)}
            </span>
            <span className="inline-flex items-center gap-1 font-mono" title={finding.sha256}>
              SHA-256 {finding.sha256.slice(0, 12)}…
            </span>
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          <CopyButton
            value={detailsOf(finding)}
            label="Copy details"
            className="g-btn-secondary h-7 px-2.5 text-[11px]"
          />
          <button
            type="button"
            onClick={onReview}
            aria-label={`${finding.is_closed ? 'Open again' : 'Mark as dealt with'}: ${finding.name}`}
            className="g-btn-secondary h-7 px-2.5 text-[11px]"
          >
            {finding.is_closed ? 'Open again' : 'Mark as dealt with'}
          </button>
        </div>
      </div>
      {finding.reviews.length > 0 && (
        <ul className="space-y-0.5 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
          {finding.reviews.map((review) => (
            <li key={review.at}>
              <span className="text-[var(--color-muted)]">
                {review.is_closed ? 'Dealt with' : 'Opened again'} by {review.by},{' '}
                <span title={formatTimestamp(review.at)}>{formatRelativeTime(review.at)}</span>
              </span>
              {review.note && `: ${review.note}`}
            </li>
          ))}
        </ul>
      )}
      <Deliveries who={finding} name={finding.name} isOpen={!finding.is_closed} />
    </li>
  );
}

/** Each time that a file went out. Many of them are only shown if somebody asks for them. */
function Deliveries({
  who,
  name,
  isOpen,
  called = 'malicious file',
}: {
  who: WhoGotIt;
  name: string;
  isOpen: boolean;
  called?: Called;
}) {
  const { passages, times } = who;
  if (passages.length === 0) return null;
  const isPartial = times > passages.length + who.withheld;
  return (
    <details open={isOpen && passages.length <= MOST_ROWS}>
      <summary className="cursor-pointer text-[11px] font-medium text-[var(--color-ink-2)] hover:text-[var(--color-ink)]">
        {plural(times, 'delivery', 'deliveries')}
      </summary>
      <div className="mt-2 rounded-[var(--radius-sm)] border border-[var(--color-rule)]">
        <table className="w-full text-xs text-left border-collapse">
          <caption className="sr-only">Who got {name}</caption>
          <thead className="hidden sm:table-header-group bg-[var(--color-paper-inset)] text-[11px] text-[var(--color-muted)]">
            <tr>
              <th className="px-3 py-1.5 font-medium">To</th>
              <th className="px-3 py-1.5 font-medium">What they got</th>
              <th className="px-3 py-1.5 font-medium">When</th>
              <th className="px-3 py-1.5 font-medium">How</th>
              <th className="px-3 py-1.5 font-medium">From</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-rule)]">
            {passages.map((p, at) => (
              <tr key={`${p.at}-${at}`} className="block sm:table-row align-top px-3 py-2 sm:p-0">
                <td className="block sm:table-cell sm:px-3 sm:py-1.5 font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                  {p.receiver || 'Not on record'}
                </td>
                <td
                  className={`block sm:table-cell sm:px-3 sm:py-1.5 ${
                    { as_it_was: 'text-[var(--verdict-critical)]', still_inside: 'text-[var(--verdict-critical)]', unknown: 'text-[var(--verdict-suspicious)]', cleaned: 'text-[var(--color-ink-2)]' }[p.received]
                  }`}
                >
                  {whatTheyGot(called)[p.received]}
                </td>
                <td className="block sm:table-cell sm:px-3 sm:py-1.5 sm:whitespace-nowrap tabular-nums text-[var(--color-ink-2)]">
                  {formatTimestamp(p.at)}
                </td>
                <td className="block sm:table-cell sm:px-3 sm:py-1.5 text-[var(--color-ink-2)]">
                  {CHANNELS[p.channel] ?? p.channel}
                  {p.transfer_id && (
                    <span className="ml-1 sm:ml-0 sm:block font-mono text-[10px] text-[var(--color-muted)]">
                      {p.transfer_id}
                    </span>
                  )}
                </td>
                <td className="block sm:table-cell sm:px-3 sm:py-1.5 text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
                  <span className="sm:hidden">From </span>
                  {p.sender}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {isPartial && (
          <p className="px-3 py-1.5 border-t border-[var(--color-rule)] text-[11px] text-[var(--color-muted)]">
            These are the latest {passages.length}.
          </p>
        )}
      </div>
    </details>
  );
}

const HASH_LENGTHS: Record<number, string> = { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' };

/** The hashes in a text, and what looks like one that was cut off or broken over two lines. */
function hashesIn(text: string): { hashes: string[]; broken: string[] } {
  const runs = [...new Set((text.match(/[0-9a-f]{16,}/gi) ?? []).map((run) => run.toLowerCase()))];
  return {
    hashes: runs.filter((run) => run.length in HASH_LENGTHS),
    broken: runs.filter((run) => !(run.length in HASH_LENGTHS)),
  };
}

interface Checked {
  answer: LookBackAnswer;
  kinds: string;
  broken: string[];
}

function CheckHashes() {
  // Another page can ask about a file.
  const [searchParams] = useSearchParams();
  const asked = searchParams.get('check') ?? '';
  const [text, setText] = useState(asked);
  const [checked, setChecked] = useState<Checked | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const check = useCallback(async (text: string) => {
    setError(null);
    setChecked(null);
    const { hashes, broken } = hashesIn(text);
    if (hashes.length === 0) {
      setError(
        broken.length > 0
          ? `This looks like a hash that was cut off: ${broken[0]}`
          : 'There is no SHA-256, SHA-1, or MD5 hash in this text.'
      );
      return;
    }
    setBusy(true);
    try {
      const body = { hashes };
      const answer = await apiRequest<LookBackAnswer>('/api/v4/look-back/ask', { method: 'POST', body });
      const kinds = Object.entries(HASH_LENGTHS)
        .map(([length, kind]) => [hashes.filter((h) => h.length === Number(length)).length, kind] as const)
        .filter(([n]) => n > 0)
        .map(([n, kind]) => `${n.toLocaleString()} ${kind}`)
        .join(', ');
      setChecked({ answer, kinds, broken });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The hashes could not be checked');
    } finally {
      setBusy(false);
    }
  }, []);

  const section = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!asked) return;
    void check(asked).then(() => section.current?.scrollIntoView({ block: 'start' }));
  }, [asked, check]);

  const found = Object.entries(checked?.answer.items ?? {})
    .flatMap(([hash, files]) => files.map((file) => ({ hash, ...file })))
    .sort(byOutcome);
  return (
    <section ref={section} id="check-hashes" className="g-surface overflow-hidden scroll-mt-20" aria-labelledby="check-title">
      <div className="g-panel-header">
        <h2 id="check-title" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Did these files go out?
        </h2>
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void check(text);
        }}
        className="p-4 space-y-3"
      >
        <Field
          label="Text with hashes"
          hint="Paste an advisory as it is. Gantry picks out up to 1,000 SHA-256, SHA-1, and MD5 hashes, and finds files in archives and mails too."
        >
          <textarea
            required
            rows={4}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            className="g-textarea font-mono text-xs"
          />
        </Field>
        <button type="submit" disabled={busy} className="g-btn-primary">
          {busy ? 'Checking…' : 'Check hashes'}
        </button>
        <FormError>{error}</FormError>
      </form>
      <div role="status" className={checked ? 'border-t border-[var(--color-rule)] px-4 py-3 space-y-1 text-xs' : ''}>
        {checked && (
          <>
            <p className="font-medium text-[var(--color-ink)]">
              <Verdict checked={checked} />
            </p>
            {checked.broken.length > 0 && (
              <p className="text-[var(--verdict-suspicious)] [overflow-wrap:anywhere]">
                Not checked, because they look cut off: {checked.broken.slice(0, 5).join(', ')}
                {checked.broken.length > 5 && `, and ${checked.broken.length - 5} more`}
              </p>
            )}
          </>
        )}
      </div>
      {found.length > 0 && (
        <ul className="border-t border-[var(--color-rule)] divide-y divide-[var(--color-rule)]">
          {found.map((file) => (
            <li key={`${file.hash}-${file.sha256}`} className="px-4 py-3 space-y-1.5">
              <h3 className="text-xs font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                {file.name}
                {file.outer_name !== file.name && (
                  <span className="font-normal text-[var(--color-ink-2)]"> in {file.outer_name}</span>
                )}
              </h3>
              <Outcomes who={file} called="file" />
              <p className="font-mono text-[11px] text-[var(--color-muted)] break-all">{file.hash}</p>
              <Deliveries who={file} name={file.name} isOpen={false} called="file" />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** The answer in one sentence, with how far it goes. */
function Verdict({ checked }: { checked: Checked }) {
  const { answer, kinds } = checked;
  const { record } = answer;
  const went = Object.keys(answer.items).length;
  if (record.passages === 0 || !record.since) {
    return <>Gantry cannot tell, because no delivery is on record.</>;
  }
  const asked = `${plural(answer.asked, 'hash', 'hashes')} (${kinds})`;
  const since = `since ${dateOf(record.since)}`;
  if (went === 0) return <>None of {asked} went out {since}. Nothing before that is on record.</>;
  return (
    <>
      {went.toLocaleString()} of {asked} went out {since}.
    </>
  );
}

function ReviewDialog({
  finding,
  onClose,
  onSaved,
}: {
  finding: LookBackFinding;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const toast = useToast();
  const isClosing = !finding.is_closed;
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      const body = { is_closed: isClosing, note };
      await apiRequest<unknown>(`/api/v4/look-back/${encodeURIComponent(finding.id)}`, {
        method: 'POST',
        body,
      });
      window.dispatchEvent(new Event(FINDINGS_CHANGED_EVENT));
      toast.success(isClosing ? `${finding.name} is dealt with` : `${finding.name} is open again`);
      onClose();
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'This could not be saved');
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={isClosing ? 'Mark as dealt with' : 'Open again'}
      subtitle={finding.name}
      footer={
        <>
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" form="review-finding" disabled={busy} className="g-btn-primary">
            {busy ? 'Saving…' : isClosing ? 'Mark as dealt with' : 'Open again'}
          </button>
        </>
      }
    >
      <form id="review-finding" onSubmit={(e) => void save(e)} className="space-y-3">
        <Field
          label={isClosing ? 'What was done?' : 'What changed?'}
          hint={
            isClosing
              ? 'Such as who was told, and whether they deleted the file. Others see this, and it goes to the audit log.'
              : 'Others see this next to what was said before, and it goes to the audit log.'
          }
        >
          <textarea
            required
            rows={4}
            maxLength={2000}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className="g-textarea"
          />
        </Field>
        <FormError>{error}</FormError>
      </form>
    </Modal>
  );
}
