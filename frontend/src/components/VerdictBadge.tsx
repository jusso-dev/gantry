import { AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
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
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] font-mono tabular-nums tracking-tight whitespace-nowrap leading-none ${
        compact ? 'px-1.5 py-[3px] text-[11px]' : 'px-2 py-1 text-[11px]'
      } ${meta.badgeClass} ${className}`}
    >
      <span>{compact ? meta.shortLabel : meta.label}</span>
      {showScore && typeof score === 'number' && (
        <span
          className={
            compact ? 'opacity-90 font-semibold' : 'opacity-90 border-l border-current/25 pl-1.5 font-semibold'
          }
        >
          {score}
        </span>
      )}
    </span>
  );
}

export function ScorePill({ score, className = '' }: { score: number; className?: string }) {
  const meta = getVerdictMeta(score);
  return (
    <span
      className={`inline-flex items-center justify-center min-w-[2.5rem] px-1.5 py-[3px] rounded-[var(--radius-sm)] border font-mono text-[11px] font-semibold tabular-nums whitespace-nowrap leading-none ${meta.softClass} ${className}`}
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
      <span className="inline-flex items-center gap-1.5 px-2 py-[3px] rounded-[var(--radius-sm)] font-mono text-[11px] font-medium whitespace-nowrap leading-none bg-[var(--verdict-info-bg)] text-[var(--verdict-info)] border border-[var(--verdict-info-rule)]">
        <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
        Analyzing
      </span>
    );
  }
  if (state === 'error') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-[3px] rounded-[var(--radius-sm)] font-mono text-[11px] font-medium whitespace-nowrap leading-none bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] border border-[var(--verdict-critical-rule)]">
        <AlertTriangle className="w-3 h-3" strokeWidth={1.75} />
        Error
      </span>
    );
  }
  if (errorCount > 0) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-[3px] rounded-[var(--radius-sm)] font-mono text-[11px] font-medium whitespace-nowrap leading-none tabular-nums bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] border border-[var(--verdict-suspicious-rule)]">
        <AlertTriangle className="w-3 h-3" strokeWidth={1.75} />
        {`Completed (${errorCount} err)`}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-[3px] rounded-[var(--radius-sm)] font-mono text-[11px] font-medium whitespace-nowrap leading-none bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] border border-[var(--verdict-safe-rule)]">
      <CheckCircle2 className="w-3 h-3" strokeWidth={1.75} />
      Completed
    </span>
  );
}
