import { Calendar } from 'lucide-react';
import type { RangeKey } from '@honeypot/shared';
import { Dropdown } from '@/components/ui/Dropdown';
import { Check } from 'lucide-react';
import { RANGE_LABELS, useRange } from '@/lib/range';

const OPTIONS: RangeKey[] = ['24h', '7d', '30d'];

export function RangePicker() {
  const { range, setRange } = useRange();
  return (
    <Dropdown
      panelClassName="w-44"
      trigger={({ toggle, open }) => (
        <button
          onClick={toggle}
          aria-expanded={open}
          className="inline-flex h-9 items-center gap-2 rounded-lg border border-line bg-white px-3 text-[13px] font-medium text-ink transition-colors hover:bg-[#F7F8FA] focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/30"
        >
          <Calendar className="h-3.5 w-3.5 text-ink-faint" />
          {RANGE_LABELS[range]}
        </button>
      )}
    >
      {(close) => (
        <>
          {OPTIONS.map((option) => (
            <button
              key={option}
              onClick={() => {
                setRange(option);
                close();
              }}
              className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium text-ink transition-colors hover:bg-neutral-soft"
            >
              {RANGE_LABELS[option]}
              {option === range && <Check className="h-3.5 w-3.5 text-accent-600" />}
            </button>
          ))}
        </>
      )}
    </Dropdown>
  );
}
