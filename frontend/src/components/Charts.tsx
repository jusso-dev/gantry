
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
      <span className="text-xs font-medium tabular-nums text-[var(--color-ink-2)] whitespace-nowrap">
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
      <div className="flex items-center justify-between gap-2 text-[11px] tabular-nums text-[var(--color-muted)]">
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
