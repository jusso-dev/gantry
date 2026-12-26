import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { SecondLook, TransferContent } from '../api/types';
import { bytesToSize } from '../lib/format';
import { Modal } from './Modal';

const LOOKS: Record<SecondLook, { title: string; spoken: string; className: string; current: string }> = {
  marking: {
    title: 'Markings',
    spoken: 'Marking',
    className: 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
    current: 'data-current:bg-[var(--verdict-suspicious)] data-current:text-[var(--color-paper-2)]',
  },
  word: {
    title: 'Words that the policy names',
    spoken: 'Word that the policy names',
    className: 'bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
    current: 'data-current:bg-[var(--verdict-info)] data-current:text-[var(--color-paper-2)]',
  },
  sensitive: {
    title: 'Sensitive data',
    spoken: 'Sensitive data',
    className: 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
    current: 'data-current:bg-[var(--verdict-critical)] data-current:text-[var(--color-paper-2)]',
  },
};

const messageOf = (err: unknown) => (err instanceof Error ? err.message : 'The file could not be read');

/** What whoever decides has to know again when they decide. */
export interface SeenContent {
  hasHiddenText: boolean;
  isIncomplete: boolean;
}

/** What is in the file of a transfer, for whoever decides about it. */
export function ReviewContent({
  transferId,
  filename,
  route,
  onClose,
  onSeen,
}: {
  transferId: string;
  filename: string;
  /** From where to where it goes. */
  route: string;
  onClose: () => void;
  /** Called when the end of the text came into view. */
  onSeen: (content: SeenContent) => void;
}) {
  const [content, setContent] = useState<TransferContent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isAtEnd, setIsAtEnd] = useState(false);
  const [place, setPlace] = useState('');
  const busy = useRef(false);
  const text = useRef<HTMLDivElement>(null);
  const end = useRef<HTMLDivElement>(null);
  const seen = useRef(onSeen);
  useEffect(() => {
    seen.current = onSeen;
  });

  const load = useCallback(
    async (before: TransferContent | null) => {
      if (busy.current) return;
      busy.current = true;
      try {
        const next = await apiRequest<TransferContent>(
          `/api/v4/transfer/quarantine/${encodeURIComponent(transferId)}/content?offset=${before?.next_offset ?? 0}`
        );
        setContent(before ? { ...next, pieces: [...before.pieces, ...next.pieces] } : next);
        setError(null);
        setPlace('');
      } catch (err) {
        setError(messageOf(err));
      } finally {
        busy.current = false;
      }
    },
    [transferId]
  );
  useEffect(() => {
    void load(null);
  }, [load]);

  // Whoever reads to the end of what is there gets the next part, or has seen all of it.
  useEffect(() => {
    if (!content || error || !end.current) return;
    const watcher = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      if (content.next_offset !== null) {
        void load(content);
        return;
      }
      watcher.disconnect();
      setIsAtEnd(true);
      seen.current({
        hasHiddenText: content.hidden.length > 0,
        isIncomplete: content.not_read.length > 0,
      });
    });
    watcher.observe(end.current);
    return () => watcher.disconnect();
  }, [content, error, load]);

  /** Go to the next place with `what`, from the one that is shown on. */
  const goTo = (kind: SecondLook | 'file', what: string, count: number) => {
    const all = [...(text.current?.querySelectorAll<HTMLElement>('mark') ?? [])];
    const places = all.filter((m) => m.dataset.kind === kind && m.dataset.what === what);
    const at = places.findIndex((m) => m.dataset.current !== undefined) + 1;
    if (at >= places.length && content?.next_offset !== null) {
      setPlace(`The next “${what}” is further on. Scroll down to read on.`);
      return;
    }
    const next = places[at % places.length];
    if (!next) return;
    all.forEach((m) => delete m.dataset.current);
    next.dataset.current = '';
    next.focus({ preventScroll: true });
    next.scrollIntoView({ block: 'center' });
    setPlace(kind === 'file' ? what : `${what}: ${(at % places.length) + 1} of ${count.toLocaleString()}`);
  };

  const files = content?.found.filter((f) => f.kind === 'file') ?? [];
  const isPlain =
    content &&
    content.found.length === files.length &&
    [content.labels, content.orders, content.hidden, content.not_read].every((of) => of.length === 0);

  return (
    <Modal open onClose={onClose} title={filename} subtitle={route} maxWidth="max-w-5xl">
      {!content && !error && (
        <div role="status" className="p-10 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-hidden />
          <span className="sr-only">Reading the file</span>
        </div>
      )}
      {error && !content && <Failure why={error} onRetry={() => void load(null)} />}
      {content && (
        <div className="-m-5 grid lg:grid-cols-[1fr_18rem] text-xs">
          <div className="min-w-0 lg:border-r border-[var(--color-rule)]">
            <div
              ref={text}
              role="region"
              dir="auto"
              tabIndex={0}
              aria-label="Text of the file"
              className="relative px-5 py-4 max-h-[60vh] overflow-auto leading-5 whitespace-pre-wrap [overflow-wrap:anywhere] [tab-size:4] [unicode-bidi:plaintext] text-[var(--color-ink)]"
            >
              {content.pieces.length === 0 && content.pictures.length === 0 && (
                <p className="py-6 text-center text-[var(--color-muted)]">There is no text to show.</p>
              )}
              {content.pieces.map((piece, at) =>
                piece.kind === 'file' ? (
                  <mark
                    key={at}
                    data-kind="file"
                    data-what={piece.what}
                    tabIndex={-1}
                    className="rounded-[2px] px-1.5 py-0.5 font-semibold outline-none bg-[var(--color-paper-3)] text-[var(--color-ink)] data-current:bg-[var(--color-ink)] data-current:text-[var(--color-paper-2)]"
                  >
                    {piece.text}
                  </mark>
                ) : piece.kind ? (
                  <mark
                    key={at}
                    data-kind={piece.kind}
                    data-what={piece.what}
                    title={piece.what}
                    tabIndex={-1}
                    className={`rounded-[2px] px-0.5 font-medium outline-none ${LOOKS[piece.kind].className} ${LOOKS[piece.kind].current}`}
                  >
                    <span className="sr-only select-none">{LOOKS[piece.kind].spoken}: </span>
                    {piece.text}
                  </mark>
                ) : (
                  piece.text
                )
              )}
              {content.pictures.map((picture) => (
                <figure key={picture.address} className="mt-5 first:mt-0">
                  <figcaption className="mb-1.5 text-[11px] text-[var(--color-muted)]">{picture.place}</figcaption>
                  <img
                    src={picture.address}
                    alt={`Picture in ${picture.place}`}
                    // Light and dark parts of a transparent picture can both be seen on this.
                    className="max-w-full max-h-[50vh] bg-[repeating-conic-gradient(#c4c4c4_0_25%,#a8a8a8_0_50%)] bg-[length:16px_16px]"
                  />
                </figure>
              ))}
              <div ref={end} className="h-px" />
            </div>
            {error && <Failure why={error} onRetry={() => void load(content)} />}
            <div
              role="status"
              className="px-5 py-2.5 min-h-9 border-t border-[var(--color-rule)] flex flex-wrap justify-between gap-x-4 gap-y-1 text-[11px] text-[var(--color-muted)]"
            >
              <span>
                {content.next_offset !== null
                  ? `${content.next_offset.toLocaleString()} of ${content.characters.toLocaleString()} characters. The rest appears as you scroll.`
                  : isAtEnd
                    ? 'You reached the end.'
                    : 'There is more below.'}
              </span>
              <span className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{place}</span>
            </div>
          </div>

          <div className="order-first lg:order-none p-4 space-y-4 border-b lg:border-b-0 border-[var(--color-rule)]">
            {content.is_cleaned ? (
              <p className="text-[var(--color-ink-2)]">
                This is the cleaned file, as it would leave.{' '}
                <span className="text-[var(--color-muted)] whitespace-nowrap">{bytesToSize(content.size)}</span>
              </p>
            ) : (
              <p className="flex gap-2 p-2.5 rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" strokeWidth={1.75} aria-hidden />
                This is the file as it was sent. It was not cleaned.
              </p>
            )}
            <Lines title="Hidden text, still in the file" lines={content.hidden} isWarning />
            <Lines title="Text that tells an AI what to do" lines={content.orders} isWarning />
            <Lines title="Not shown here" lines={content.not_read} isWarning />
            {(Object.keys(LOOKS) as SecondLook[]).map((kind) => {
              const found = content.found.filter((f) => f.kind === kind);
              return (
                found.length > 0 && (
                  <Note key={kind} title={LOOKS[kind].title}>
                    <ul className="flex flex-wrap gap-1.5">
                      {found.map((f) => (
                        <li key={f.what}>
                          <button
                            type="button"
                            title="Go to the next one"
                            onClick={() => goTo(kind, f.what, f.count)}
                            className={`rounded-[var(--radius-xs)] px-1.5 py-0.5 text-left font-medium cursor-pointer hover:underline ${LOOKS[kind].className}`}
                          >
                            {f.what}
                            {f.count > 1 && ` × ${f.count.toLocaleString()}`}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </Note>
                )
              );
            })}
            {files.length > 0 && (
              <Note title="Files">
                <ul className="space-y-1 max-h-48 overflow-y-auto">
                  {files.map((f) => (
                    <li key={f.what}>
                      <button
                        type="button"
                        title="Go to this file"
                        onClick={() => goTo('file', f.what, 1)}
                        className="text-left cursor-pointer text-[var(--color-ink-2)] hover:underline [overflow-wrap:anywhere]"
                      >
                        {f.what}
                      </button>
                    </li>
                  ))}
                </ul>
              </Note>
            )}
            <Lines title="Security labels" lines={content.labels} />
            <Lines
              title="Hidden text that was taken out"
              lines={content.hidden_before.filter((line) => !content.hidden.includes(line))}
            />
            {isPlain && (
              <p className="text-[var(--color-muted)]">No marking, sensitive data, or hidden text was found.</p>
            )}
            {content.words_withheld && (
              <p className="text-[var(--color-muted)]">
                The policy also looks for certain words. Only administrators see them here.
              </p>
            )}
          </div>
        </div>
      )}
    </Modal>
  );
}

function Failure({ why, onRetry }: { why: string; onRetry: () => void }) {
  return (
    <div className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
      <p role="alert" className="min-w-0 flex-1 basis-60 text-[var(--verdict-critical)]">
        {why}
      </p>
      <button type="button" onClick={onRetry} className="g-btn-secondary h-7 px-2.5 text-[11px]">
        Try again
      </button>
    </div>
  );
}

function Lines({ title, lines, isWarning }: { title: string; lines: string[]; isWarning?: boolean }) {
  if (lines.length === 0) return null;
  return (
    <Note title={title} isWarning={isWarning}>
      <ul className="space-y-1 text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </Note>
  );
}

function Note({ title, isWarning, children }: { title: string; isWarning?: boolean; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <h3
        className={`text-[11px] font-medium ${isWarning ? 'text-[var(--verdict-suspicious)]' : 'text-[var(--color-muted)]'}`}
      >
        {title}
      </h3>
      {children}
    </div>
  );
}
