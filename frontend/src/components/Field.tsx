import { cloneElement, useId } from 'react';
import type { ReactElement, ReactNode } from 'react';

/** A control with its label above it and, if needed, an explanation below. */
export function Field({
  label,
  hint,
  compact = false,
  className,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  /** A smaller label, for forms with many fields. */
  compact?: boolean;
  className?: string;
  children: ReactElement<{ id?: string; 'aria-describedby'?: string }>;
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
      {cloneElement(children, { id, ...(hint ? { 'aria-describedby': hintId } : {}) })}
      {hint && (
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
