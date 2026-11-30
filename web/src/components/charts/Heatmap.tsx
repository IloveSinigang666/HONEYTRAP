import { useMemo } from 'react';

const DAY_LABELS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/** Day-of-week × hour activity heatmap, pure divs. */
export function HourlyHeatmap({ data }: { data: { day: number; hour: number; count: number }[] }) {
  const max = useMemo(() => Math.max(1, ...data.map((d) => d.count)), [data]);
  const byCell = useMemo(() => {
    const map = new Map<string, number>();
    for (const d of data) map.set(`${d.day}:${d.hour}`, d.count);
    return map;
  }, [data]);

  return (
    <div>
      <div className="flex gap-2">
        <div className="flex w-9 shrink-0 flex-col justify-around pt-[2px]">
          {DAY_LABELS.map((d) => (
            <span key={d} className="text-[11px] leading-none text-ink-faint">
              {d}
            </span>
          ))}
        </div>
        <div className="min-w-0 flex-1">
          <div className="grid gap-[3px]" style={{ gridTemplateColumns: 'repeat(24, minmax(0, 1fr))' }}>
            {Array.from({ length: 7 }).flatMap((_, day) =>
              Array.from({ length: 24 }).map((_, hour) => {
                const count = byCell.get(`${day}:${hour}`) ?? 0;
                const intensity = count / max;
                return (
                  <div
                    key={`${day}:${hour}`}
                    title={`${DAY_LABELS[day]} ${String(hour).padStart(2, '0')}:00 — ${count} events`}
                    className="aspect-square rounded-[3px] transition-transform hover:scale-125"
                    style={{
                      background: count === 0 ? '#F1F3F6' : `rgba(40, 76, 115, ${0.12 + 0.88 * intensity})`,
                    }}
                  />
                );
              }),
            )}
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-ink-faint">
            <span>00:00</span>
            <span>12:00</span>
            <span>23:00 UTC</span>
          </div>
        </div>
      </div>
      <div className="mt-3 flex items-center justify-end gap-1.5 text-[11px] text-ink-faint">
        Less
        {[0.1, 0.3, 0.55, 0.8, 1].map((o) => (
          <span key={o} className="h-2.5 w-2.5 rounded-[3px]" style={{ background: `rgba(40, 76, 115, ${o})` }} />
        ))}
        More
      </div>
    </div>
  );
}
