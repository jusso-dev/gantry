import { getTlpStyle } from '../lib/classification';

export function ClassificationBadge({
  classification,
  size = 'sm',
  className = '',
}: {
  classification?: string | null;
  size?: 'xs' | 'sm';
  className?: string;
}) {
  const style = getTlpStyle(classification);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[var(--radius-sm)] border font-mono uppercase tracking-[0.12em] font-semibold whitespace-nowrap leading-none ${
        size === 'xs' ? 'px-1.5 py-[3px] text-[10px]' : 'px-2 py-1 text-[11px]'
      } ${style.pillClass} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${style.dotClass}`} />
      {style.label}
    </span>
  );
}

export function ClassificationBanner({ classification }: { classification?: string | null }) {
  const style = getTlpStyle(classification);
  return (
    <div
      className={`w-full h-[26px] flex items-center justify-center gap-2 px-4 text-[10px] font-mono font-semibold tracking-[0.2em] uppercase select-none shrink-0 ${style.bannerClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${style.dotClass}`} />
      <span>{style.label}</span>
    </div>
  );
}
