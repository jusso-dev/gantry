import React, { useEffect, useId, useRef, useState } from 'react';
import { AlertTriangle, Loader2, X } from 'lucide-react';

const FOCUSABLE =
  'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])';

function focusableIn(dialog: HTMLElement): HTMLElement[] {
  return [...dialog.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.checkVisibility());
}

/** The dialogs that are open, the topmost last. Only that one listens to the keyboard. */
const openDialogs: HTMLElement[] = [];

/**
 * Closes a dialog with Escape, keeps the page behind it from scrolling, keeps keyboard focus in it,
 * and returns the focus to where it was afterwards. Put the ref on the dialog.
 *
 * Focus starts at the element with `data-first-focus`, else at the first field, else at the dialog
 * itself, so that a screen reader reads its title.
 */
function useDialog(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });

  useEffect(() => {
    const dialog = ref.current;
    if (!open || !dialog) return;
    const before = document.activeElement;
    // On the root, not on the body: `overflow-x: clip` there would turn the body into a scroll box of
    // its own, and the sidebar would scroll away.
    const root = document.documentElement;
    const overflow = root.style.overflow;
    root.style.overflow = 'hidden';
    openDialogs.push(dialog);
    const first =
      dialog.querySelector<HTMLElement>('[data-first-focus]') ??
      dialog.querySelector<HTMLElement>(
        'input:not(:disabled), select:not(:disabled), textarea:not(:disabled)'
      ) ??
      dialog;
    first.focus({ preventScroll: true });

    const onKey = (e: KeyboardEvent) => {
      if (openDialogs[openDialogs.length - 1] !== dialog) return;
      if (e.key === 'Escape') {
        // Else the dialog below would be the topmost by the time it hears of the same key.
        e.stopImmediatePropagation();
        close.current();
      }
      if (e.key !== 'Tab') return;
      const items = focusableIn(dialog);
      if (items.length === 0) {
        e.preventDefault();
        return;
      }
      const [start, end] = [items[0], items[items.length - 1]];
      const current = document.activeElement;
      const isLeaving = e.shiftKey ? current === start || current === dialog : current === end;
      if (isLeaving || !dialog.contains(current)) {
        e.preventDefault();
        (e.shiftKey ? end : start).focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      openDialogs.splice(openDialogs.indexOf(dialog), 1);
      root.style.overflow = overflow;
      if (before instanceof HTMLElement && before.isConnected) before.focus({ preventScroll: true });
    };
  }, [open]);
  return ref;
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  maxWidth = 'max-w-xl',
  hasUnsaved = 'typed',
  children,
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  maxWidth?: string;
  /**
   * Whether closing loses something. Then a click outside does nothing, and Escape and the X ask
   * first. By default that is once somebody has typed or chosen something in the dialog.
   */
  hasUnsaved?: 'typed' | 'always' | 'never';
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  const titleId = useId();
  const hasTyped = useRef(false);
  const [isAsking, setIsAsking] = useState(false);
  const wouldLose = () =>
    hasUnsaved === 'always' || (hasUnsaved === 'typed' && hasTyped.current);
  const close = () => (wouldLose() ? setIsAsking(true) : onClose());
  const dialogRef = useDialog(open, close);

  useEffect(() => {
    hasTyped.current = false;
    setIsAsking(false);
  }, [open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[var(--z-modal)] flex items-center justify-center p-4"
      onInput={() => {
        hasTyped.current = true;
      }}
    >
      <div
        className="fixed inset-0"
        style={{ backgroundColor: 'rgba(10, 9, 8, 0.72)' }}
        onClick={() => {
          if (!wouldLose()) onClose();
        }}
        aria-hidden="true"
      />
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`relative z-10 outline-none w-full ${maxWidth} rounded-[var(--radius-md)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] flex flex-col max-h-[88vh]`}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-3.5 border-b border-[var(--color-rule)]">
          <div className="min-w-0">
            <h2 id={titleId} className="text-sm font-semibold text-[var(--color-ink)] [overflow-wrap:anywhere]">
              {title}
            </h2>
            {subtitle && (
              <p className="text-xs text-[var(--color-muted)] mt-0.5 line-clamp-3 [overflow-wrap:anywhere]">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={close}
            className="rounded-[var(--radius-sm)] p-1 text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer shrink-0"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" strokeWidth={1.75} />
          </button>
        </div>
        <div className="p-5 overflow-y-auto flex-1 text-[var(--color-ink)]">{children}</div>
        {footer && (
          <div className="px-5 py-3 border-t border-[var(--color-rule)] flex items-center justify-end gap-2 bg-[var(--color-paper)] rounded-b-[var(--radius-md)]">
            {footer}
          </div>
        )}
      </div>
      {isAsking && (
        <ConfirmModal
          open
          onClose={() => setIsAsking(false)}
          onConfirm={onClose}
          title="Close without saving?"
          message="What you entered here is lost."
          confirmLabel="Discard"
          cancelLabel="Keep editing"
        />
      )}
    </div>
  );
}

export function ConfirmModal({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  variant = 'danger',
  busy = false,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  message: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'danger' | 'primary';
  busy?: boolean;
}) {
  return (
    <Modal
      open={open}
      onClose={busy ? () => {} : onClose}
      title={title}
      maxWidth="max-w-md"
      hasUnsaved="never"
      footer={
        <>
          <button
            type="button"
            disabled={busy}
            data-first-focus
            onClick={onClose}
            className="g-btn-secondary"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void onConfirm()}
            className={variant === 'danger' ? 'g-btn-danger' : 'g-btn-primary'}
          >
            {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {confirmLabel}
          </button>
        </>
      }
    >
      <div className="flex items-start gap-3 text-xs leading-relaxed text-[var(--color-ink-2)]">
        <AlertTriangle
          className={`w-4 h-4 shrink-0 mt-0.5 ${
            variant === 'danger'
              ? 'text-[var(--verdict-critical)]'
              : 'text-[var(--color-accent)]'
          }`}
          strokeWidth={1.75}
        />
        <div className="min-w-0 flex-1">{message}</div>
      </div>
    </Modal>
  );
}

export function SlideOver({
  open,
  onClose,
  title,
  subtitle,
  widthClass = 'max-w-2xl',
  headerExtra,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  widthClass?: string;
  headerExtra?: React.ReactNode;
  children: React.ReactNode;
}) {
  const titleId = useId();
  const dialogRef = useDialog(open, onClose);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[var(--z-modal)] flex justify-end">
      <div
        className="fixed inset-0"
        style={{ backgroundColor: 'rgba(10, 9, 8, 0.72)' }}
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`relative z-10 outline-none w-full ${widthClass} h-full bg-[var(--color-paper-2)] border-l border-[var(--color-rule-strong)] flex flex-col`}
      >
        <div className="flex items-start justify-between gap-3 px-5 py-3.5 border-b border-[var(--color-rule)] bg-[var(--color-paper)]">
          <div className="min-w-0 flex-1">
            <h2 id={titleId} className="text-sm font-semibold text-[var(--color-ink)] truncate">
              {title}
            </h2>
            {subtitle && (
              <p className="text-xs text-[var(--color-muted)] mt-0.5 truncate">
                {subtitle}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {headerExtra}
            <button
              type="button"
              onClick={onClose}
              className="rounded-[var(--radius-sm)] p-1.5 text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)] transition-colors duration-[var(--dur-short)] cursor-pointer"
              aria-label="Close drawer"
            >
              <X className="w-4 h-4" strokeWidth={1.75} />
            </button>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto p-5 text-[var(--color-ink)]">{children}</div>
      </div>
    </div>
  );
}
