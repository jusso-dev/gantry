import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { TextOfFile } from '../api/types';
import { ClassificationBadge } from './ClassificationBadge';
import { CopyButton } from './CopyButton';

/** Characters that are asked for at a time. */
const PART = 50_000;

const messageOf = (err: unknown, fallback: string) => (err instanceof Error ? err.message : fallback);

const words = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'word' : 'words'}`;

async function read(sha256: string, offset: number): Promise<TextOfFile> {
  const body = { sha256, offset, limit: PART };
  return apiRequest<TextOfFile>('/api/v4/text', { method: 'POST', body });
}

/** The text of a file as an assistant gets it, and what is not in it. */
export function SafeText({ sha256 }: { sha256: string }) {
  const [found, setFound] = useState<TextOfFile | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const wanted = useRef(sha256);
  const shown = useRef<HTMLPreElement>(null);
  const load = useCallback(async () => {
    wanted.current = sha256;
    setFound(null);
    setError(null);
    try {
      const text = await read(sha256, 0);
      if (wanted.current === sha256) setFound(text);
    } catch (err) {
      if (wanted.current === sha256) setError(messageOf(err, 'The text could not be read'));
    }
  }, [sha256]);
  useEffect(() => {
    void load();
  }, [load]);

  const more = async () => {
    if (!found?.next_offset || busy) return;
    setBusy(true);
    try {
      const next = await read(sha256, found.next_offset);
      if (wanted.current !== sha256) return;
      setFound({ ...next, text: found.text + next.text });
      setError(null);
      // The button is gone.
      if (next.next_offset === null) shown.current?.focus({ preventScroll: true });
    } catch (err) {
      setError(messageOf(err, 'The rest could not be read'));
    } finally {
      setBusy(false);
    }
  };

  if (error && !found) {
    return (
      <div className="g-surface p-4 flex flex-wrap items-center justify-between gap-3 text-xs text-[var(--color-ink-2)]">
        <p role="alert" className="min-w-0 flex-1 basis-60">
          There is no text to show. {error}
        </p>
        <button type="button" onClick={() => void load()} className="g-btn-secondary h-7 px-2.5 text-[11px]">
          Try again
        </button>
      </div>
    );
  }
  if (!found) {
    return (
      <div className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
        <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
      </div>
    );
  }
  return (
    <section className="g-surface overflow-hidden" aria-label="Text of the file">
      <div className="g-panel-header flex-wrap">
        <p className="min-w-0 flex-1 basis-60 text-[11px] text-[var(--color-muted)]">
          What an assistant gets if it asks Gantry for this file: what a person sees of it, without sensitive data.
        </p>
        <div className="flex items-center gap-2">
          {found.marking && <ClassificationBadge classification={found.marking} size="xs" />}
          {found.text && (
            <CopyButton
              value={found.text}
              label={found.next_offset === null ? 'Copy text' : 'Copy the shown part'}
              className="g-btn-secondary h-7 px-2.5 text-[11px]"
            />
          )}
        </div>
      </div>
      <Notes found={found} />
      {found.text ? (
        <pre
          ref={shown}
          dir="auto"
          tabIndex={0}
          aria-label="Text"
          className="px-4 py-3 max-h-[70vh] overflow-auto text-xs leading-5 font-sans whitespace-pre-wrap [overflow-wrap:anywhere] [tab-size:4] [unicode-bidi:plaintext] text-[var(--color-ink)]"
        >
          {found.text}
        </pre>
      ) : (
        <p className="px-6 py-8 text-center text-xs text-[var(--color-muted)]">No text is left to show.</p>
      )}
      {found.next_offset !== null && (
        <div className="px-4 py-2.5 border-t border-[var(--color-rule)] flex items-center gap-3 text-[11px] text-[var(--color-muted)]">
          <button
            type="button"
            aria-disabled={busy}
            onClick={() => void more()}
            className="g-btn-secondary h-7 px-2.5 text-[11px]"
          >
            {busy ? 'Loading…' : 'Show more'}
          </button>
          {[...found.text].length.toLocaleString()} of {found.characters.toLocaleString()} characters
        </div>
      )}
      {error && (
        <p role="alert" className="px-4 pb-3 text-xs text-[var(--verdict-critical)]">
          {error}
        </p>
      )}
    </section>
  );
}

/** What an assistant is told next to the text. */
function Notes({ found }: { found: TextOfFile }) {
  const { orders, left_out: leftOut, redacted, not_read: notRead } = found;
  if (orders.length + leftOut.length + redacted.length + notRead.length === 0) return null;
  return (
    <dl className="px-4 py-3 grid gap-x-4 gap-y-1.5 sm:grid-cols-[9rem_1fr] text-xs border-b border-[var(--color-rule)]">
      {orders.length > 0 && (
        <Note title="Orders for an AI" isWarning>
          {orders.map((order) => (
            <span key={order} className="block">
              {order}
            </span>
          ))}
        </Note>
      )}
      {leftOut.length > 0 && (
        <Note title="Left out">
          {leftOut.map((left) => (
            <span key={left.what} className="block">
              {words(left.words)}: {left.what}
            </span>
          ))}
        </Note>
      )}
      {redacted.length > 0 && (
        <Note title="Blacked out">
          {redacted.map((r) => `${r.what}${r.count > 1 ? ` (${r.count.toLocaleString()} times)` : ''}`).join(', ')}
        </Note>
      )}
      {notRead.length > 0 && (
        <Note title="Not in the text" isWarning>
          {notRead.map((why) => (
            <span key={why} className="block">
              {why}
            </span>
          ))}
        </Note>
      )}
    </dl>
  );
}

function Note({ title, isWarning, children }: { title: string; isWarning?: boolean; children: ReactNode }) {
  return (
    <>
      <dt className={isWarning ? 'font-medium text-[var(--verdict-suspicious)]' : 'text-[var(--color-muted)]'}>
        {title}
      </dt>
      <dd className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{children}</dd>
    </>
  );
}
