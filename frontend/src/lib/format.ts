import type { Submission } from '../api/types';

export function bytesToSize(bytes?: number | null): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes)) return '0 B';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatRelativeTime(iso?: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffSec = Math.round((date.getTime() - Date.now()) / 1000);
  const abs = Math.abs(diffSec);
  const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

  if (abs < 60) return rtf.format(diffSec, 'second');
  if (abs < 3600) return rtf.format(Math.round(diffSec / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(diffSec / 3600), 'hour');
  if (abs < 2592000) return rtf.format(Math.round(diffSec / 86400), 'day');
  if (abs < 31536000) return rtf.format(Math.round(diffSec / 2592000), 'month');
  return rtf.format(Math.round(diffSec / 31536000), 'year');
}

export function formatTimestamp(iso?: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date);
}

export function formatUptime(secs?: number | null): string {
  if (!secs || secs < 0) return '0s';
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = Math.floor(secs % 60);
  const parts: string[] = [];
  if (d > 0) parts.push(`${d}d`);
  if (h > 0) parts.push(`${h}h`);
  if (m > 0) parts.push(`${m}m`);
  if (parts.length === 0 || (d === 0 && h === 0)) parts.push(`${s}s`);
  return parts.join(' ');
}

export function truncateHash(hash?: string | null, len = 12): string {
  if (!hash) return '—';
  if (hash.length <= len + 4) return hash;
  return `${hash.slice(0, len)}…`;
}

export function toTitleCase(key: string): string {
  return key
    .replace(/[_\-.]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function getFileTypeLabel(file?: { file_type?: string; type?: string } | null): string {
  return file?.file_type || file?.type || 'unknown';
}

export function normalizeTreeNodeNames(name: string | string[] | undefined): string[] {
  if (!name) return ['unnamed'];
  if (Array.isArray(name)) return name.length > 0 ? name : ['unnamed'];
  return [name];
}

/** What to say after a submission was deleted, including files that others still use. */
export function deletedMessage(
  sid: string,
  { files_deleted, files_kept }: { files_deleted: number; files_kept: number }
): string {
  const kept = files_kept > 0 ? ` Files kept: ${files_kept}.` : '';
  return `Deleted submission ${sid}. Files deleted: ${files_deleted}.${kept}`;
}

/** What to call a submission. Gantry describes one without a description by the name of its file. */
export function submissionName(sub: Submission): string {
  const description = sub.params?.description?.replace(/^Inspection of file: /, '');
  return description || sub.files?.[0]?.name || sub.sid;
}

/** A value of the API as words: `NON-MALICIOUS` and `highly_malicious` as anybody would write them. */
export function inWords(value?: string | null): string {
  const words = (value ?? '').replace(/_/g, ' ').toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** An ID made of a name: lowercase letters, digits, and hyphens. */
export function idOfName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}
