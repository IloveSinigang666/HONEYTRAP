import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { Card, CardHeader } from '@/components/ui/Card';
import { InlineSpinner } from '@/components/ui/Feedback';
import { HBarList } from '@/components/charts/HBarList';
import { HourlyHeatmap } from '@/components/charts/Heatmap';
import { DataTable } from '@/components/ui/DataTable';
import { Meter, ProgressBar } from '@/components/ui/Progress';
import { PageHeader, RiskMeter, SourceCell } from '@/components/shared';
import { RangePicker } from '@/components/RangePicker';
import { useAnalytics } from '@/api/hooks';
import { useRange } from '@/lib/range';
import { fmtCompact, fmtNum, truncate } from '@/lib/format';

const PROTOCOL_COLORS: Record<string, string> = {
  ssh: '#284C73',
  http: '#5E88AC',
  ftp: '#8FAECB',
  mysql: '#B9CDE0',
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#B45353',
  high: '#96713C',
  medium: '#5E88AC',
  low: '#8FAECB',
  info: '#DCE6F0',
};

const AXIS_TICK = { fontSize: 11, fill: '#94A3B8' };

function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-line bg-white px-3 py-2 text-xs shadow-pop">
      <div className="mb-1 font-medium text-ink">{label}</div>
      {payload.filter((p) => (p.value ?? 0) > 0).map((p) => (
        <div key={p.name} className="flex items-center gap-2 whitespace-nowrap text-ink-muted">
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: p.color }} />
          {p.name}: <span className="font-medium tabular-nums text-ink">{fmtNum(p.value)}</span>
        </div>
      ))}
    </div>
  );
}

export default function AnalyticsPage() {
  const { range } = useRange();
  const { data, isLoading } = useAnalytics(range);

  if (isLoading || !data) {
    return (
      <>
        <PageHeader title="Analytics" subtitle="Trend analysis across protocols, sources and severity" />
        <Card>
          <InlineSpinner label="Crunching aggregates…" />
        </Card>
      </>
    );
  }

  const topSourceMax = Math.max(1, ...data.topSources.map((s) => s.totalSessions));

  return (
    <>
      <PageHeader
        title="Analytics"
        subtitle="Trend analysis across protocols, sources and severity"
        actions={<RangePicker />}
      />

      <div className="mb-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader title="Sessions by protocol" subtitle="Stacked session starts over time" />
          <div className="px-3 pb-4">
            <ResponsiveContainer width="100%" height={260}>
              <AreaChart data={data.sessionsByProtocol} margin={{ top: 8, right: 12, left: -6, bottom: 0 }}>
                <CartesianGrid stroke="#EEF1F5" vertical={false} />
                <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#E2E6EC' }} tick={AXIS_TICK} minTickGap={24} dy={6} />
                <YAxis tickLine={false} axisLine={false} tick={AXIS_TICK} width={40} tickFormatter={(v: number) => fmtCompact(v)} />
                <Tooltip content={<ChartTooltip />} cursor={{ stroke: '#B9CDE0', strokeDasharray: '3 3' }} />
                {(['ssh', 'http', 'ftp', 'mysql'] as const).map((p) => (
                  <Area
                    key={p}
                    type="monotone"
                    dataKey={p}
                    name={p === 'mysql' ? 'MySQL' : p.toUpperCase()}
                    stackId="1"
                    stroke={PROTOCOL_COLORS[p]}
                    strokeWidth={1.5}
                    fill={PROTOCOL_COLORS[p]}
                    fillOpacity={0.55}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="xl:col-span-4">
          <CardHeader title="Severity mix" subtitle="Session severity over time" />
          <div className="px-3 pb-4">
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={data.severityMix} margin={{ top: 8, right: 12, left: -6, bottom: 0 }} barCategoryGap="28%">
                <CartesianGrid stroke="#EEF1F5" vertical={false} />
                <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#E2E6EC' }} tick={AXIS_TICK} minTickGap={20} dy={6} />
                <YAxis tickLine={false} axisLine={false} tick={AXIS_TICK} width={40} tickFormatter={(v: number) => fmtCompact(v)} />
                <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(40, 76, 115, 0.05)' }} />
                <Legend
                  wrapperStyle={{ fontSize: 11, color: '#64748B' }}
                  formatter={(v: string) => v.charAt(0).toUpperCase() + v.slice(1)}
                />
                {(['critical', 'high', 'medium', 'low', 'info'] as const).map((s) => (
                  <Bar key={s} dataKey={s} name={s} stackId="a" fill={SEVERITY_COLORS[s]} radius={s === 'info' ? [3, 3, 0, 0] : undefined} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <div className="mb-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-7">
          <CardHeader title="When attackers work" subtitle="Event volume by weekday and hour (UTC)" />
          <div className="px-5 pb-5">
            <HourlyHeatmap data={data.hourlyHeatmap} />
          </div>
        </Card>
        <Card className="xl:col-span-5">
          <CardHeader title="Top source countries" subtitle="Approximate attribution" />
          <div className="px-5 pb-5">
            <HBarList items={data.topCountries.map((c) => ({ label: c.country, value: c.count }))} />
          </div>
        </Card>
      </div>

      <div className="mb-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-6">
          <CardHeader title="Event types" subtitle="Most frequent observed event classes" />
          <div className="px-5 pb-5">
            <HBarList items={data.eventTypes.map((e) => ({ label: truncate(e.label, 22), value: e.count, tooltip: e.label }))} />
          </div>
        </Card>
        <Card className="xl:col-span-6">
          <CardHeader title="Session duration" subtitle="How long interactions last" />
          <div className="px-5 pb-5">
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={data.durationBuckets} margin={{ top: 8, right: 8, left: -6, bottom: 0 }} barCategoryGap="30%">
                <CartesianGrid stroke="#EEF1F5" vertical={false} />
                <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: '#E2E6EC' }} tick={AXIS_TICK} dy={6} />
                <YAxis tickLine={false} axisLine={false} tick={AXIS_TICK} width={40} tickFormatter={(v: number) => fmtCompact(v)} />
                <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(40, 76, 115, 0.05)' }} />
                <Bar dataKey="count" name="Sessions" fill="#284C73" fillOpacity={0.85} radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Source leaderboard" subtitle="Most active source addresses in range" />
        <div className="divide-y divide-line-subtle px-2 pb-3">
          {data.topSources.map((s, i) => (
            <div key={s.ip} className="flex items-center gap-3 px-3 py-2.5">
              <span className="w-6 text-center text-[13px] font-semibold tabular-nums text-ink-faint">{i + 1}</span>
              <div className="w-56">
                <SourceCell ip={s.ip} countryCode={s.geo.countryCode} sublabel={`${s.geo.city}, ${s.geo.country}`} />
              </div>
              <div className="hidden min-w-0 flex-1 md:block">
                <div className="text-[12.5px] text-ink-muted">{s.geo.isp}</div>
                <div className="text-[11px] text-ink-faint">{s.topClassification}</div>
              </div>
              <div className="w-36">
                <ProgressBar value={(s.totalSessions / topSourceMax) * 100} />
              </div>
              <div className="w-16 text-right text-[13px] font-medium tabular-nums text-ink">{fmtNum(s.totalSessions)}</div>
              <div className="w-24 text-right">
                <Meter value={s.reputation.score} />
              </div>
              <div className="w-20 text-right">
                <RiskMeter value={Math.min(100, Math.round((s.criticalSessions / Math.max(1, s.totalSessions)) * 100))} />
              </div>
            </div>
          ))}
        </div>
      </Card>
    </>
  );
}
