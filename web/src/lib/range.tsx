/** Global date-range context shared by the topbar and range-aware pages. */

import { createContext, useContext, useMemo, useState, type ReactNode } from 'react';
import type { RangeKey } from '@honeypot/shared';

export const RANGE_LABELS: Record<RangeKey, string> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

interface RangeContextValue {
  range: RangeKey;
  setRange: (r: RangeKey) => void;
}

const RangeContext = createContext<RangeContextValue>({ range: '7d', setRange: () => undefined });

export function RangeProvider({ children }: { children: ReactNode }) {
  const [range, setRange] = useState<RangeKey>('7d');
  const value = useMemo(() => ({ range, setRange }), [range]);
  return <RangeContext.Provider value={value}>{children}</RangeContext.Provider>;
}

export function useRange(): RangeContextValue {
  return useContext(RangeContext);
}
