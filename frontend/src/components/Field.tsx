import { cloneElement, useEffect, useId, useRef } from 'react';
import type { ReactElement, ReactNode } from 'react';

/** A control with its label above it and, if needed, an explanation below. */
export function Field({
  label,
  hint,
  error,
  compact = false,
  className,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  /** What is wrong with the value. */
  error?: string;
  /** A smaller label, for forms with many fields. */
  compact?: boolean;
  className?: string;
  children: ReactElement<{ id?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean }>;
}) {
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div className={className}>
      <label
        htmlFor={id}
        className={`block mb-1 font-medium text-[var(--color-ink-2)] ${compact ? 'text-[11px]' : 'text-xs'}`}
      >
        {label}
      </label>
      {cloneElement(children, {
        id,
        ...(hint || error ? { 'aria-describedby': hintId } : {}),
        ...(error ? { 'aria-invalid': true } : {}),
      })}
      {error && (
        <p id={hintId} role="alert" className="mt-1 text-[11px] text-[var(--verdict-critical)]">
          {error}
        </p>
      )}
      {hint && !error && (
        <p id={hintId} className="mt-1 text-[11px] text-[var(--color-muted)]">
          {hint}
        </p>
      )}
    </div>
  );
}

/** A checkbox with its label next to it and, if needed, an explanation below. */
export function CheckField({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: ReactNode;
  hint?: ReactNode;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}) {
  const id = useId();
  const hintId = `${id}-hint`;
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={hint ? hintId : undefined}
        className="mt-0.5 accent-[var(--color-accent)] cursor-pointer disabled:cursor-not-allowed"
      />
      <div className="min-w-0 text-xs">
        <label
          htmlFor={id}
          className={
            disabled
              ? 'text-[var(--color-muted)]'
              : 'text-[var(--color-ink-2)] cursor-pointer'
          }
        >
          {label}
        </label>
        {hint && (
          <p id={hintId} className="text-[11px] text-[var(--color-muted)]">
            {hint}
          </p>
        )}
      </div>
    </div>
  );
}

/** A part of a long form, below a line. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <fieldset className="border-t border-[var(--color-rule)] pt-4">
      <legend className="float-left w-full mb-3 text-xs font-semibold text-[var(--color-ink)]">
        {title}
      </legend>
      <div className="clear-both space-y-3">{children}</div>
    </fieldset>
  );
}

/** Why a form was not saved, if that is about no single field. */
export function FormError({ children }: { children: string | null }) {
  const shown = useRef<HTMLParagraphElement>(null);
  // Only once for each message, or it would be in the way of whoever corrects the form.
  useEffect(() => {
    shown.current?.scrollIntoView({ block: 'nearest' });
  }, [children]);
  if (!children) return null;
  return (
    <p
      role="alert"
      ref={shown}
      className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2 text-xs text-[var(--verdict-critical)]"
    >
      {children}
    </p>
  );
}
