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
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] font-medium tabular-nums whitespace-nowrap leading-none ${
        compact ? 'px-1.5 py-[3px] text-[11px]' : 'px-2 py-1 text-xs'
      } ${meta.badgeClass} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${meta.gutterClass}`} />
      <span>{compact ? meta.shortLabel : meta.label}</span>
      {showScore && typeof score === 'number' && (
        <span className="font-normal font-mono text-[11px]">{score}</span>
      )}
    </span>
  );
}

export function ScorePill({ score, className = '' }: { score: number; className?: string }) {
  const meta = getVerdictMeta(score);
  return (
    <span
      className={`inline-flex items-center justify-center min-w-[2.25rem] px-1.5 py-[3px] rounded-[var(--radius-xs)] text-[11px] font-mono font-medium tabular-nums whitespace-nowrap leading-none ${meta.softClass} ${className}`}
    >
      {score}
    </span>
  );
}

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
        Analyzing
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
        {`Completed (${errorCount} err)`}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-[var(--color-ink-2)] whitespace-nowrap">
      <span className="w-1.5 h-1.5 rounded-full bg-[var(--verdict-safe)]" />
      Completed
    </span>
  );
}
