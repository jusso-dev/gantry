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
  const strokeWidth = 12;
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
      <div className="relative w-36 h-36 shrink-0 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] p-1.5">
        <svg viewBox="0 0 140 140" className="w-full h-full -rotate-90">
          {/* Hairline outer & inner instrument guides */}
          <circle
            cx="70"
            cy="70"
            r={radius + strokeWidth / 2 + 1}
            fill="none"
            stroke="var(--color-rule)"
            strokeWidth="0.75"
          />
          <circle
            cx="70"
            cy="70"
            r={radius - strokeWidth / 2 - 1}
            fill="none"
            stroke="var(--color-rule)"
            strokeWidth="0.75"
          />
          {/* Base track */}
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="var(--color-paper-3)"
            strokeWidth={strokeWidth}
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
                    className="transition-[stroke-dasharray,stroke-dashoffset] duration-300"
                  />
                )
            )}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="text-2xl font-bold font-mono tabular-nums text-[var(--color-ink)] leading-none"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            {total}
          </span>
          <span className="mt-1 text-[9px] font-mono uppercase tracking-[0.16em] text-[var(--color-muted)]">
            Analyzed
          </span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-2.5">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round(seg.ratio * 100) : 0;
          return (
            <div key={seg.key} className="space-y-1">
              <div className="flex items-center justify-between text-xs gap-2">
                <span className="flex items-center gap-2 text-[var(--color-ink-2)] truncate">
                  <span
                    className="w-2 h-2 rounded-[2px] shrink-0"
                    style={{ backgroundColor: seg.color }}
                  />
                  {seg.label}
                </span>
                <span className="font-mono tabular-nums text-[var(--color-ink)] shrink-0">
                  {seg.count}{' '}
                  <span className="text-[var(--color-muted)]">({pct}%)</span>
                </span>
              </div>
              <div className="h-1.5 w-full rounded-[2px] bg-[var(--color-paper-inset)] border border-[var(--color-rule)] overflow-hidden">
                <div
                  className="h-full transition-[width] duration-300"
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
  const val =
    typeof entropy === 'number' && Number.isFinite(entropy)
      ? Math.max(0, Math.min(8, entropy))
      : 0;
  const pct = (val / 8) * 100;
  const fillColor =
    val >= 7.2
      ? 'var(--verdict-critical)'
      : val >= 6.5
        ? 'var(--color-accent)'
        : val >= 4.0
          ? 'var(--verdict-suspicious)'
          : 'var(--verdict-safe)';

  return (
    <div className="flex items-center gap-2.5 min-w-[140px]">
      <div className="relative flex-1 h-2 rounded-[2px] bg-[var(--color-paper-inset)] border border-[var(--color-rule)] overflow-hidden">
        <div
          className="h-full transition-[width] duration-200"
          style={{ width: `${pct}%`, backgroundColor: fillColor }}
        />
      </div>
      <span className="font-mono text-xs tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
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
  const viewWidth = Math.max(safeValues.length * 6, 120);
  const viewHeight = 64;

  const getColor = (v: number) => {
    const t = Math.max(0, Math.min(1, (v - min) / span));
    if (t > 0.88) return 'var(--verdict-critical)';
    if (t > 0.72) return 'var(--verdict-malicious)';
    if (t > 0.5) return 'var(--color-accent)';
    if (t > 0.28) return 'var(--verdict-suspicious)';
    return 'var(--color-rule-strong)';
  };

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-[var(--color-muted)]">
        <span className="truncate">{label || 'Block Entropy / Metric Profile'}</span>
        <span className="shrink-0">
          {min.toFixed(1)} – {max.toFixed(1)} ({safeValues.length} buckets)
        </span>
      </div>
      <svg
        viewBox={`0 0 ${viewWidth} ${viewHeight}`}
        preserveAspectRatio="none"
        className="w-full h-16 rounded-[var(--radius-sm)] border border-[var(--color-rule)] bg-[var(--color-paper-inset)] block"
      >
        {/* Hairline instrument gridlines at 25%, 50%, 75% */}
        <line
          x1="0"
          y1={viewHeight * 0.25}
          x2={viewWidth}
          y2={viewHeight * 0.25}
          stroke="var(--color-rule)"
          strokeWidth="0.75"
          strokeDasharray="2 2"
        />
        <line
          x1="0"
          y1={viewHeight * 0.5}
          x2={viewWidth}
          y2={viewHeight * 0.5}
          stroke="var(--color-rule)"
          strokeWidth="0.75"
          strokeDasharray="2 2"
        />
        <line
          x1="0"
          y1={viewHeight * 0.75}
          x2={viewWidth}
          y2={viewHeight * 0.75}
          stroke="var(--color-rule)"
          strokeWidth="0.75"
          strokeDasharray="2 2"
        />

        {safeValues.map((v, i) => {
          const norm = Math.max(0.05, Math.min(1, (v - min) / span));
          const barH = norm * (viewHeight - 6);
          const w = viewWidth / safeValues.length;
          return (
            <rect
              key={i}
              x={i * w}
              y={viewHeight - barH}
              width={Math.max(w - 0.75, 1)}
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
