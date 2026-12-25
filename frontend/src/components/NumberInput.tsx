import { useState } from 'react';
import type { InputHTMLAttributes } from 'react';

/**
 * A number between `min` and `max`. It can be typed freely: what is out of range is corrected when
 * the field is left, not after each key, which would turn the start of "250" into something else.
 */
export function NumberInput({
  value,
  min,
  max,
  onChange,
  ...input
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'value' | 'min' | 'max' | 'onChange'> & {
  value: number;
  min: number;
  max: number;
  onChange: (value: number) => void;
}) {
  // What is being typed, until the field is left.
  const [typed, setTyped] = useState<string | null>(null);
  return (
    <input
      {...input}
      type="number"
      min={min}
      max={max}
      value={typed ?? value}
      onChange={(e) => {
        setTyped(e.target.value);
        const number = Number(e.target.value);
        if (e.target.value !== '' && number >= min && number <= max) onChange(number);
      }}
      // Else scrolling the page would change the number under the pointer.
      onWheel={(e) => e.currentTarget.blur()}
      onBlur={(e) => {
        const number = Number(e.target.value);
        if (e.target.value !== '' && Number.isFinite(number)) {
          onChange(Math.min(max, Math.max(min, number)));
        }
        setTyped(null);
      }}
    />
  );
}
