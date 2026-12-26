/** A state in words, with a dot of its colour. */
export function StatusDot({
  label,
  dotClass,
  textClass,
}: {
  label: string;
  dotClass: string;
  textClass: string;
}) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-[11px] font-medium shrink-0 ${textClass}`}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotClass}`} aria-hidden="true" />
      {label}
    </span>
  );
}
