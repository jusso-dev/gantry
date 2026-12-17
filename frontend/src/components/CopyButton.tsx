import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

export function CopyButton({
  value,
  label,
  className = '',
}: {
  value: string;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // fallback ignored
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      title={copied ? 'Copied!' : `Copy ${label || 'value'}`}
      className={`inline-flex items-center gap-1 rounded-[var(--radius-sm)] px-1.5 py-0.5 text-xs whitespace-nowrap cursor-pointer transition-colors duration-[var(--dur-short)] ${
        copied
          ? 'text-[var(--verdict-safe)] bg-[var(--verdict-safe-bg)]'
          : 'text-[var(--color-muted)] hover:text-[var(--color-ink)] hover:bg-[var(--color-paper-3)]'
      } ${className}`}
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 shrink-0" strokeWidth={1.75} />
      ) : (
        <Copy className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
      )}
      {label && <span>{copied ? 'Copied' : label}</span>}
    </button>
  );
}
