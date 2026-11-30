export interface TabItem {
  id: string;
  label: string;
  count?: number;
}

export function Tabs({
  items,
  active,
  onChange,
  className = '',
}: {
  items: TabItem[];
  active: string;
  onChange: (id: string) => void;
  className?: string;
}) {
  return (
    <div className={`flex items-center gap-1 ${className}`} role="tablist">
      {items.map((item) => {
        const isActive = item.id === active;
        return (
          <button
            key={item.id}
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(item.id)}
            className={`rounded-lg px-3 py-1.5 text-[13px] font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/30 ${
              isActive ? 'bg-accent-soft text-accent-700' : 'text-ink-muted hover:bg-neutral-soft hover:text-ink'
            }`}
          >
            {item.label}
            {item.count !== undefined && (
              <span className={`ml-1.5 rounded px-1 text-[11px] ${isActive ? 'bg-accent-100 text-accent-700' : 'bg-neutral-soft text-ink-faint'}`}>
                {item.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
