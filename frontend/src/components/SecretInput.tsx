import { useState } from 'react';
import type { InputHTMLAttributes } from 'react';
import { Eye, EyeOff } from 'lucide-react';

/** A password field with a button that shows what was typed. `name` says what it is, for the button. */
export function SecretInput({
  name,
  className = '',
  ...input
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'name'> & { name: string }) {
  const [isShown, setIsShown] = useState(false);
  const Icon = isShown ? EyeOff : Eye;
  return (
    <div className="relative">
      <input
        autoComplete="off"
        {...input}
        type={isShown ? 'text' : 'password'}
        className={`g-input pr-9! ${className}`}
      />
      <button
        type="button"
        onClick={() => setIsShown((shown) => !shown)}
        className="absolute right-1 top-1/2 -translate-y-1/2 grid h-6 w-6 place-items-center rounded-[var(--radius-xs)] text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
        aria-label={`${isShown ? 'Hide' : 'Show'} ${name}`}
      >
        <Icon className="w-3.5 h-3.5" strokeWidth={1.75} />
      </button>
    </div>
  );
}
