import React, { useEffect } from 'react';
import { X } from 'lucide-react';

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  maxWidth = 'max-w-xl',
  children,
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  maxWidth?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[var(--z-modal)] flex items-center justify-center p-4">
      <div
        className="fixed inset-0"
        style={{ backgroundColor: 'rgba(10, 9, 8, 0.72)' }}
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        role="dialog"
        aria-modal="true"
        className={`relative z-10 w-full ${maxWidth} rounded-[var(--radius-md)] border border-[var(--color-rule-strong)] bg-[var(--color-paper-2)] flex flex-col max-h-[88vh]`}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-3.5 border-b border-[var(--color-rule)]">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-[var(--color-ink)]">{title}</h2>
            {subtitle && (
              <p className="text-xs text-[var(--color-muted)] mt-0.5 truncate">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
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
    </div>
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
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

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
        role="dialog"
        aria-modal="true"
        className={`relative z-10 w-full ${widthClass} h-full bg-[var(--color-paper-2)] border-l border-[var(--color-rule-strong)] flex flex-col`}
      >
        <div className="flex items-start justify-between gap-3 px-5 py-3.5 border-b border-[var(--color-rule)] bg-[var(--color-paper)]">
          <div className="min-w-0 flex-1">
            <h2 className="text-sm font-semibold text-[var(--color-ink)] truncate">{title}</h2>
            {subtitle && (
              <p className="text-xs font-mono text-[var(--color-muted)] mt-0.5 truncate">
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
