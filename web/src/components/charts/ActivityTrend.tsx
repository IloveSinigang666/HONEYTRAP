import {
  Area, CartesianGrid, ComposedChart, Line, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import type { TimeseriesPoint } from '@honeypot/shared';
import { fmtCompact, fmtNum } from '@/lib/format';

function TrendTooltip({ active, payload, label }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-line bg-white px-3 py-2 text-xs shadow-pop">
      <div className="mb-1 font-medium text-ink">{label}</div>
      {payload.map((p) => (
        <div key={p.name} className="flex items-center gap-2 whitespace-nowrap text-ink-muted">
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: p.color }} />
          {p.name}: <span className="font-medium tabular-nums text-ink">{fmtNum(p.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function ActivityTrendChart({ data, height = 264 }: { data: TimeseriesPoint[]; height?: number }) {
  const max = Math.max(1, ...data.map((d) => d.interactions));
  const avg = data.length ? data.reduce((s, d) => s + d.interactions, 0) / data.length : 0;
  return (
    <ResponsiveContainer width="100%" height={height}>
      <ComposedChart data={data} margin={{ top: 10, right: 12, left: -6, bottom: 0 }}>
        <CartesianGrid stroke="#EEF1F5" vertical={false} />
        <XAxis
          dataKey="label"
          tickLine={false}
          axisLine={{ stroke: '#E2E6EC' }}
          tick={{ fontSize: 11, fill: '#94A3B8' }}
          interval="preserveStartEnd"
          minTickGap={28}
          dy={6}
        />
        <YAxis
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 11, fill: '#94A3B8' }}
          width={44}
          domain={[0, Math.ceil(max * 1.15)]}
          tickFormatter={(v: number) => fmtCompact(v)}
        />
        <Tooltip content={<TrendTooltip />} cursor={{ stroke: '#B9CDE0', strokeDasharray: '3 3' }} />
        <ReferenceLine
          y={avg}
          stroke="#94A3B8"
          strokeDasharray="4 4"
          label={{ value: `Avg ${fmtCompact(Math.round(avg))}`, position: 'insideTopRight', fill: '#64748B', fontSize: 11 }}
        />
        <Area
          type="monotone"
          dataKey="interactions"
          name="Interactions"
          stroke="#284C73"
          strokeWidth={2}
          fill="#284C73"
          fillOpacity={0.07}
          activeDot={{ r: 3.5, fill: '#284C73', stroke: '#fff', strokeWidth: 1.5 }}
        />
        <Line type="monotone" dataKey="uniqueSources" name="Unique sources" stroke="#8FAECB" strokeWidth={2} dot={false} />
      </ComposedChart>
    </ResponsiveContainer>
  );
}
