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
      className={`inline-flex items-center gap-1.5 rounded font-mono tabular-nums tracking-tight ${
        compact ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-xs'
      } ${meta.badgeClass} ${className}`}
    >
      <span>{compact ? meta.shortLabel : meta.label}</span>
      {showScore && typeof score === 'number' && (
        <span className="opacity-90 border-l border-current/25 pl-1.5">{score}</span>
      )}
    </span>
  );
}

export function ScorePill({ score, className = '' }: { score: number; className?: string }) {
  const meta = getVerdictMeta(score);
  return (
    <span
      className={`inline-flex items-center justify-center min-w-[2.5rem] px-1.5 py-0.5 rounded border font-mono text-xs font-semibold tabular-nums ${meta.softClass} ${className}`}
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
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-medium bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30">
        <Loader2 className="w-3 h-3 animate-spin" />
        Analyzing
      </span>
    );
  }
  if (state === 'error' || errorCount > 0) {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-medium bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30">
        <AlertTriangle className="w-3 h-3" />
        {state === 'error' ? 'Error' : `Completed (${errorCount} err)`}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">
      <CheckCircle2 className="w-3 h-3" />
      Completed
    </span>
  );
}
