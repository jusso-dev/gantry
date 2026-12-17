import type { VerdictKey } from '../api/types';

export interface VerdictMeta {
  key: VerdictKey;
  label: string;
  shortLabel: string;
  badgeClass: string;
  softClass: string;
  textClass: string;
  gutterClass: string;
  hexColor: string;
}

export function scoreToVerdict(score: number): VerdictKey {
  if (score < 0) return 'safe';
  if (score < 100) return 'info';
  if (score < 500) return 'suspicious';
  if (score < 1000) return 'malicious';
  return 'highly_malicious';
}

export const VERDICT_META: Record<VerdictKey, VerdictMeta> = {
  safe: {
    key: 'safe',
    label: 'Safe',
    shortLabel: 'SAFE',
    badgeClass: 'bg-emerald-600 text-white dark:bg-emerald-500/90 dark:text-slate-950 font-semibold',
    softClass:
      'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800/70',
    textClass: 'text-emerald-600 dark:text-emerald-400',
    gutterClass: 'bg-emerald-500',
    hexColor: '#10b981',
  },
  info: {
    key: 'info',
    label: 'Info',
    shortLabel: 'INFO',
    badgeClass: 'bg-slate-600 text-white dark:bg-sky-900/80 dark:text-sky-200 font-semibold',
    softClass:
      'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800/70 dark:text-slate-300 dark:border-slate-700',
    textClass: 'text-slate-600 dark:text-sky-400',
    gutterClass: 'bg-sky-500/70',
    hexColor: '#38bdf8',
  },
  suspicious: {
    key: 'suspicious',
    label: 'Suspicious',
    shortLabel: 'SUSP',
    badgeClass: 'bg-amber-500 text-slate-950 dark:bg-amber-500 dark:text-slate-950 font-semibold',
    softClass:
      'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-800/70',
    textClass: 'text-amber-600 dark:text-amber-400',
    gutterClass: 'bg-amber-500',
    hexColor: '#f59e0b',
  },
  malicious: {
    key: 'malicious',
    label: 'Malicious',
    shortLabel: 'MAL',
    badgeClass: 'bg-red-600 text-white dark:bg-red-600 dark:text-white font-semibold',
    softClass:
      'bg-red-50 text-red-700 border-red-200 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800/70',
    textClass: 'text-red-600 dark:text-red-400',
    gutterClass: 'bg-red-500',
    hexColor: '#ef4444',
  },
  highly_malicious: {
    key: 'highly_malicious',
    label: 'Highly Malicious',
    shortLabel: 'CRIT',
    badgeClass: 'bg-rose-800 text-white dark:bg-rose-700 dark:text-white font-bold',
    softClass:
      'bg-rose-100 text-rose-900 border-rose-300 dark:bg-rose-950/70 dark:text-rose-200 dark:border-rose-700',
    textClass: 'text-rose-700 dark:text-rose-300',
    gutterClass: 'bg-rose-600',
    hexColor: '#be123c',
  },
};

export function getVerdictMeta(scoreOrKey: number | string | undefined | null): VerdictMeta {
  if (typeof scoreOrKey === 'number' && Number.isFinite(scoreOrKey)) {
    return VERDICT_META[scoreToVerdict(scoreOrKey)];
  }
  if (typeof scoreOrKey === 'string') {
    const k = scoreOrKey.toLowerCase().replace(/[\s-]+/g, '_');
    if (k in VERDICT_META) return VERDICT_META[k as VerdictKey];
    if (k === 'non_malicious' || k === 'clean') return VERDICT_META.info;
    if (k === 'highly_suspicious') return VERDICT_META.suspicious;
  }
  return VERDICT_META.info;
}
