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
    shortLabel: 'Safe',
    badgeClass: 'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)] font-medium',
    softClass: 'bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]',
    textClass: 'text-[var(--verdict-safe)]',
    gutterClass: 'bg-[var(--verdict-safe)]',
    hexColor: 'var(--verdict-safe)',
  },
  info: {
    key: 'info',
    label: 'Info',
    shortLabel: 'Info',
    badgeClass: 'bg-[var(--color-paper-inset)] text-[var(--color-ink-2)] font-medium',
    softClass: 'bg-[var(--color-paper-inset)] text-[var(--color-ink-2)]',
    textClass: 'text-[var(--verdict-info)]',
    gutterClass: 'bg-[var(--verdict-info)]',
    hexColor: 'var(--verdict-info)',
  },
  suspicious: {
    key: 'suspicious',
    label: 'Suspicious',
    shortLabel: 'Suspicious',
    badgeClass: 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)] font-medium',
    softClass: 'bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]',
    textClass: 'text-[var(--verdict-suspicious)]',
    gutterClass: 'bg-[var(--verdict-suspicious)]',
    hexColor: 'var(--verdict-suspicious)',
  },
  malicious: {
    key: 'malicious',
    label: 'Malicious',
    shortLabel: 'Malicious',
    badgeClass: 'bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)] font-medium',
    softClass: 'bg-[var(--verdict-malicious-bg)] text-[var(--verdict-malicious)]',
    textClass: 'text-[var(--verdict-malicious)]',
    gutterClass: 'bg-[var(--verdict-malicious)]',
    hexColor: 'var(--verdict-malicious)',
  },
  highly_malicious: {
    key: 'highly_malicious',
    label: 'Critical',
    shortLabel: 'Critical',
    badgeClass: 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)] font-medium',
    softClass: 'bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]',
    textClass: 'text-[var(--verdict-critical)]',
    gutterClass: 'bg-[var(--verdict-critical)]',
    hexColor: 'var(--verdict-critical)',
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
