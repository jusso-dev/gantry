import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { SecondLook, TransferContent } from '../api/types';
import { bytesToSize } from '../lib/format';
import { Modal } from './Modal';

const LOOKS: Record<SecondLook, { title: string; className: string }> = {
  marking: {
    title: 'Markings',
    className: 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
  },
  word: {
    title: 'Words that the policy names',
    className: 'bg-[var(--verdict-info-bg)] text-[var(--verdict-info)]',
  },
  sensitive: {
    title: 'Sensitive data',
    className: 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
  },
};

const messageOf = (err: unknown) => (err instanceof Error ? err.message : 'The file could not be read');


/** What is in the file of a transfer, for whoever decides about it. */
export function ReviewContent({
  transferId,
  filename,
  onClose,
  onSeen,
}: {
  transferId: string;
  filename: string;
  onClose: () => void;
  /** Called once all of the file was shown. */
  onSeen: () => void;
}) {
  const [content, setContent] = useState<TransferContent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const text = useRef<HTMLDivElement>(null);
  const seen = useRef(onSeen);
  useEffect(() => {
    seen.current = onSeen;
  });

  const load = useCallback(
    async (before: TransferContent | null) => {
      setBusy(true);
      try {
        const next = await apiRequest<TransferContent>(
          `/api/v4/transfer/quarantine/${encodeURIComponent(transferId)}/content?offset=${before?.next_offset ?? 0}`
        );
        setContent(before ? { ...next, pieces: [...before.pieces, ...next.pieces] } : next);
        setError(null);
        if (next.next_offset === null) seen.current();
      } catch (err) {
        setError(messageOf(err));
      } finally {
        setBusy(false);
      }
    },
    [transferId]
  );
  useEffect(() => {
    void load(null);
  }, [load]);

  /** Go to the next place with `what`, from the one that is shown on. */
  const goTo = (kind: SecondLook, what: string) => {
    const box = text.current;
    if (!box) return;
    const all = [...box.querySelectorAll<HTMLElement>('mark')];
    const places = all.filter((m) => m.dataset.kind === kind && m.dataset.what === what);
    const now = places.findIndex((m) => m.dataset.current !== undefined);
    all.forEach((m) => delete m.dataset.current);
    const next = places[(now + 1) % places.length];
    if (!next) return;
    next.dataset.current = '';
    next.scrollIntoView({ block: 'center' });
  };

  return (
    <Modal open onClose={onClose} title={filename} maxWidth="max-w-5xl">
      {!content && !error && (
        <div className="p-10 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
        </div>
      )}
      {error && !content && (
        <div className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <p role="alert" className="min-w-0 flex-1 basis-60 text-[var(--color-ink-2)]">
            {error}
          </p>
          <button type="button" onClick={() => void load(null)} className="g-btn-secondary h-7 px-2.5 text-[11px]">
            Try again
          </button>
        </div>
      )}
      {content && (
        <div className="-m-5 grid lg:grid-cols-[1fr_18rem] text-xs">
          <div className="min-w-0 lg:border-r border-[var(--color-rule)]">
            {content.picture && (
              <div className="p-4 flex justify-center bg-[var(--color-paper-2)]">
                <img src={content.picture} alt={`The picture ${filename}`} className="max-w-full max-h-[60vh] object-contain" />
              </div>
            )}
            <div
              ref={text}
              role="region"
              dir="auto"
              tabIndex={0}
              aria-label="Text of the file"
              className="px-5 py-4 max-h-[60vh] overflow-auto leading-5 whitespace-pre-wrap [overflow-wrap:anywhere] [tab-size:4] [unicode-bidi:plaintext] text-[var(--color-ink)]"
            >
              {content.pieces.length === 0 && (
                <p className="py-6 text-center text-[var(--color-muted)]">There is no text to show.</p>
              )}
              {content.pieces.map((piece, at) =>
                piece.kind ? (
                  <mark
                    key={at}
                    data-kind={piece.kind}
                    data-what={piece.what}
                    title={piece.what}
                    className={`rounded-[2px] px-0.5 font-medium data-current:outline-2 data-current:outline-current ${LOOKS[piece.kind].className}`}
                  >
                    {piece.text}
                  </mark>
                ) : (
                  piece.text
                )
              )}
            </div>
            {content.next_offset !== null && (
              <div className="px-4 py-2.5 border-t border-[var(--color-rule)] flex flex-wrap items-center gap-3 text-[11px] text-[var(--color-muted)]">
                <button
                  type="button"
                  aria-disabled={busy}
                  onClick={() => !busy && void load(content)}
                  className="g-btn-secondary h-7 px-2.5 text-[11px]"
                >
                  {busy ? 'Loading…' : 'Show more'}
                </button>
                {content.next_offset.toLocaleString()} of {content.characters.toLocaleString()} characters. It
                counts as looked at when all of it was shown.
              </div>
            )}
            {error && (
              <p role="alert" className="px-4 pb-3 text-[var(--verdict-critical)]">
                {error}
              </p>
            )}
          </div>

          <div className="p-4 space-y-4 border-t lg:border-t-0 border-[var(--color-rule)]">
            {content.is_cleaned ? (
              <p className="text-[var(--color-ink-2)]">
                This is the cleaned file, as it would leave.{' '}
                <span className="text-[var(--color-muted)]">{bytesToSize(content.size)}</span>
              </p>
            ) : (
              <p className="flex gap-2 p-2.5 rounded-[var(--radius-sm)] border border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" strokeWidth={1.75} aria-hidden />
                This is the file as it was sent. It was not cleaned.
              </p>
            )}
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
                            onClick={() => goTo(kind, f.what)}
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
            <Lines title="Security labels" lines={content.labels} />
            <Lines title="Orders for an AI" lines={content.orders} isWarning />
            <Lines
              title="Hidden, and still in the file"
              lines={content.hidden}
              isWarning
            />
            <Lines
              title="Hidden in the file that was sent, and taken out"
              lines={content.hidden_before.filter((line) => !content.hidden.includes(line))}
            />
            <Lines title="Not in the text" lines={content.not_read} isWarning />
            {content.found.length === 0 && content.next_offset === null && (
              <p className="text-[var(--color-muted)]">
                No marking, no sensitive data, and nothing that the policy looks for was found in the text.
              </p>
            )}
          </div>
        </div>
      )}
    </Modal>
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
