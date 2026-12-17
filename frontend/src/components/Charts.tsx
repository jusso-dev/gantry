import { VERDICT_META } from '../lib/verdict';
import type { VerdictKey } from '../api/types';

export interface VerdictDistributionData {
  safe: number;
  info: number;
  suspicious: number;
  malicious: number;
  highly_malicious: number;
}

const ORDERED_KEYS: VerdictKey[] = [
  'highly_malicious',
  'malicious',
  'suspicious',
  'info',
  'safe',
];

export function VerdictDonutChart({ data }: { data: VerdictDistributionData }) {
  const total = ORDERED_KEYS.reduce((acc, k) => acc + (data[k] || 0), 0);
  const radius = 52;
  const strokeWidth = 14;
  const circumference = 2 * Math.PI * radius;

  let offset = 0;
  const segments = ORDERED_KEYS.map((key) => {
    const count = data[key] || 0;
    const ratio = total > 0 ? count / total : 0;
    const dash = ratio * circumference;
    const seg = {
      key,
      count,
      ratio,
      dash,
      offset,
      color: VERDICT_META[key].hexColor,
      label: VERDICT_META[key].label,
    };
    offset += dash;
    return seg;
  });

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6">
      <div className="relative w-36 h-36 shrink-0">
        <svg viewBox="0 0 140 140" className="w-full h-full -rotate-90">
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-slate-200 dark:text-slate-800"
          />
          {total > 0 &&
            segments.map(
              (seg) =>
                seg.count > 0 && (
                  <circle
                    key={seg.key}
                    cx="70"
                    cy="70"
                    r={radius}
                    fill="none"
                    stroke={seg.color}
                    strokeWidth={strokeWidth}
                    strokeDasharray={`${seg.dash} ${circumference - seg.dash}`}
                    strokeDashoffset={-seg.offset}
                    strokeLinecap="butt"
                    className="transition-all duration-500"
                  />
                )
            )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {total}
          </span>
          <span className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Analyzed
          </span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-2">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round(seg.ratio * 100) : 0;
          return (
            <div key={seg.key} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                  <span
                    className="w-2.5 h-2.5 rounded-xs shrink-0"
                    style={{ backgroundColor: seg.color }}
                  />
                  {seg.label}
                </span>
                <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                  {seg.count}{' '}
                  <span className="text-slate-400 dark:text-slate-500">({pct}%)</span>
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{ width: `${pct}%`, backgroundColor: seg.color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function EntropyBar({ entropy }: { entropy?: number | null }) {
  const val = typeof entropy === 'number' && Number.isFinite(entropy) ? Math.max(0, Math.min(8, entropy)) : 0;
  const pct = (val / 8) * 100;
  const color =
    val >= 7.2
      ? 'bg-red-500'
      : val >= 6.5
        ? 'bg-amber-500'
        : val >= 4.0
          ? 'bg-sky-500'
          : 'bg-emerald-500';

  return (
    <div className="flex items-center gap-2.5 min-w-[140px]">
      <div className="flex-1 h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
        {val.toFixed(2)} / 8.0
      </span>
    </div>
  );
}

export function ColormapGraph({
  values,
  domain = [0, 8],
  label,
}: {
  values: number[];
  domain?: [number, number];
  label?: string;
}) {
  const [min, max] = domain;
  const span = max - min || 1;
  const safeValues = values.length > 0 ? values : [0];

  const getColor = (v: number) => {
    const t = Math.max(0, Math.min(1, (v - min) / span));
    if (t > 0.88) return '#ef4444';
    if (t > 0.72) return '#f59e0b';
    if (t > 0.45) return '#38bdf8';
    return '#10b981';
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
        <span>{label || 'Block Entropy / Metric Profile'}</span>
        <span>
          Domain: {min.toFixed(1)} – {max.toFixed(1)} ({safeValues.length} buckets)
        </span>
      </div>
      <svg
        viewBox={`0 0 ${Math.max(safeValues.length * 6, 120)} 64`}
        preserveAspectRatio="none"
        className="w-full h-16 rounded border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950"
      >
        {safeValues.map((v, i) => {
          const norm = Math.max(0.05, Math.min(1, (v - min) / span));
          const barH = norm * 58;
          const w = Math.max(safeValues.length * 6, 120) / safeValues.length;
          return (
            <rect
              key={i}
              x={i * w}
              y={64 - barH}
              width={Math.max(w - 0.6, 1)}
              height={barH}
              fill={getColor(v)}
            >
              <title>
                Block {i}: {v.toFixed(3)}
              </title>
            </rect>
          );
        })}
      </svg>
    </div>
  );
}
