import type { ReactNode } from 'react';
import { fmtNum } from '@/lib/format';

export interface HBarItem {
  label: ReactNode;
  sublabel?: ReactNode;
  value: number;
  tooltip?: string;
}

/** Minimalist monochrome horizontal bar list (no chart library needed). */
export function HBarList({ items, max: maxOverride }: { items: HBarItem[]; max?: number }) {
  const max = maxOverride ?? Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="flex flex-col gap-2.5">
      {items.map((item, i) => {
        const ratio = Math.max(0.04, item.value / max);
        return (
          <div key={i} className="group flex items-center gap-3" title={item.tooltip}>
            <div className="w-28 shrink-0 truncate text-[13px] text-ink-muted" title={typeof item.label === 'string' ? item.label : undefined}>
              {item.label}
            </div>
            <div className="h-5 min-w-0 flex-1">
              <div
                className="h-5 rounded-md bg-accent-600/85 transition-all duration-500 group-hover:bg-accent-600"
                style={{ width: `${ratio * 100}%`, opacity: 0.45 + 0.55 * ratio }}
              />
            </div>
            <div className="w-14 shrink-0 text-right text-[13px] font-medium tabular-nums text-ink">{fmtNum(item.value)}</div>
          </div>
        );
      })}
    </div>
  );
}
