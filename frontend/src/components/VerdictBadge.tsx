import { Loader2 } from 'lucide-react';
import { getVerdictMeta } from '../lib/verdict';
import type { SubmissionState } from '../api/types';

export function VerdictBadge({
  score,
  verdict,
  showScore = true,
  compact = false,
  className = '',
}: {
  score?: number | null;
  verdict?: string | null;
  showScore?: boolean;
  compact?: boolean;
  className?: string;
}) {
  const meta = getVerdictMeta(typeof score === 'number' ? score : verdict);
  if (meta.key === 'info' || meta.key === 'safe') {
    return (
      <span className={`whitespace-nowrap text-xs text-[var(--color-muted)] tabular-nums ${className}`}>
        {meta.label}
        {showScore && !!score && ` ${score}`}
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] font-medium tabular-nums whitespace-nowrap leading-none ${
        compact ? 'px-1.5 py-[3px] text-[11px]' : 'px-2 py-1 text-xs'
      } ${meta.badgeClass} ${className}`}
    >
      <span>{compact ? meta.shortLabel : meta.label}</span>
      {showScore && typeof score === 'number' && <span className="font-normal">{score}</span>}
    </span>
  );
}

/** What a submission waits for, or what went wrong. Nothing for one that is done. */
export function SubmissionStateBadge({
  state,
  errorCount = 0,
}: {
  state: SubmissionState | string;
  errorCount?: number;
}) {
  if (state === 'submitted') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-[var(--verdict-info)] whitespace-nowrap">
        <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
        Analysing
      </span>
    );
  }
  if (state === 'error') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-[var(--verdict-critical)] whitespace-nowrap">
        <span className="w-1.5 h-1.5 rounded-full bg-[var(--verdict-critical)]" />
        Error
      </span>
    );
  }
  if (errorCount > 0) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-[var(--verdict-suspicious)] tabular-nums whitespace-nowrap">
        <span className="w-1.5 h-1.5 rounded-full bg-[var(--verdict-suspicious)]" />
        {errorCount === 1 ? '1 service failed' : `${errorCount} services failed`}
      </span>
    );
  }
  return null;
}
