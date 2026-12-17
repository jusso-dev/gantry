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
      className={`inline-flex items-center gap-1.5 rounded border font-mono uppercase tracking-wider font-semibold ${
        size === 'xs' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      } ${style.pillClass} ${className}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${style.dotClass}`} />
      {style.label}
    </span>
  );
}

export function ClassificationBanner({ classification }: { classification?: string | null }) {
  const style = getTlpStyle(classification);
  return (
    <div
      className={`w-full text-center py-0.5 px-4 text-[11px] font-mono font-bold tracking-[0.2em] uppercase select-none ${style.bannerClass}`}
    >
      {style.label}
    </div>
  );
}
