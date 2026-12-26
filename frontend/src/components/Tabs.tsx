/** A row of tabs. The arrow keys move between them. */
export function Tabs<Id extends string>({
  label,
  tabs,
  selected,
  onSelect,
  className = '',
}: {
  /** What the tabs are of, for screen readers. */
  label: string;
  tabs: readonly { id: Id; label: string; count?: number }[];
  selected: Id;
  onSelect: (id: Id) => void;
  className?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={label}
      onKeyDown={(e) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        const buttons = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
        const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
        if (!step || at < 0) return;
        const next = buttons[(at + step + buttons.length) % buttons.length];
        next.focus();
        next.click();
      }}
      className={`g-tabs ${className}`}
    >
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={selected === tab.id}
          onClick={() => onSelect(tab.id)}
          className="g-tab"
        >
          {tab.label}
          {tab.count !== undefined && <span className="g-tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}
