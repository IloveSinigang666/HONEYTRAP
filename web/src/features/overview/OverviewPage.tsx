import { useNavigate } from 'react-router-dom';
import type { ColumnDef } from '@tanstack/react-table';
import {
  Activity, Crosshair, Download, Globe, LayoutGrid, Radar, Timer,
} from 'lucide-react';
import type { RangeKey, RecentSessionRow } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { DataTable } from '@/components/ui/DataTable';
import { CardSkeleton, ErrorBlock, Skeleton } from '@/components/ui/Feedback';
import { ActivityTrendChart } from '@/components/charts/ActivityTrend';
import { HBarList } from '@/components/charts/HBarList';
import { WorldMap } from '@/components/charts/WorldMap';
import {
  KpiCard, PageHeader, ProtocolTag, SeverityBadge, SourceCell, StatusBadge, TechniqueChip,
} from '@/components/shared';
import { RangePicker } from '@/components/RangePicker';
import { useOverview } from '@/api/hooks';
import { useRange, RANGE_LABELS } from '@/lib/range';
import { PROTOCOL_META, PROTOCOL_ORDER } from '@/lib/constants';
import { fmtCompact, fmtNum, greeting, timeAgo } from '@/lib/format';
import { downloadFile } from '@/lib/api';
import { useToast } from '@/lib/toast';

const KPI_ICONS = {
  sensors: Radar,
  interactions: Activity,
  sources: Globe,
  sessions: Timer,
  indicators: Crosshair,
  techniques: LayoutGrid,
};

export default function OverviewPage() {
  const { range } = useRange();
  const navigate = useNavigate();
  const { toast } = useToast();
  const { data, isLoading, isError, error, refetch } = useOverview(range);

  async function exportEvents() {
    try {
      await downloadFile(`/api/export/events.csv?range=${range}&limit=20000`, `honeypot-events-${range}.csv`);
      toast('Interaction export downloaded (sanitized).');
    } catch {
      toast('Export failed — check that the API is reachable.');
    }
  }

  if (isError) {
    return (
      <>
        <PageHeader title="Overview" subtitle="Fleet-wide activity across all honeypot sensors" />
        <Card>
          <ErrorBlock message={(error as Error)?.message ?? 'Failed to load overview'} onRetry={() => void refetch()} />
        </Card>
      </>
    );
  }

  const kpis = data?.kpis;
  const flagCount = data?.recentSessions.filter((s) => s.severity === 'critical' || s.severity === 'high').length ?? 0;

  return (
    <>
      {/* Greeting hero */}
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold leading-8 tracking-[-0.01em] text-ink">{greeting()}, Analyst</h1>
          <p className="mt-1 text-sm leading-5 text-ink-muted">
            {isLoading ? (
              <Skeleton className="h-5 w-96" />
            ) : (
              <>
                <span className="font-medium text-ink">{fmtNum(kpis?.totalInteractions.value)}</span> interactions across{' '}
                <span className="font-medium text-ink">{kpis?.activeSensors.value} active sensors</span> in the{' '}
                {RANGE_LABELS[range].toLowerCase()} · {flagCount} recent sessions flagged for review
              </>
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <RangePicker />
          <Button icon={<Download className="h-4 w-4" />} onClick={() => void exportEvents()}>
            Export events
          </Button>
        </div>
      </div>

      {/* KPI row */}
      <div className="mb-4 grid grid-cols-2 gap-4 sm:grid-cols-3 xl:grid-cols-6">
        <KpiCard icon={KPI_ICONS.sensors} label="Active honeypots" value={fmtNum(kpis?.activeSensors.value)} delta={kpis?.activeSensors.delta} loading={isLoading} />
        <KpiCard icon={KPI_ICONS.interactions} tone="neutral" label="Total interactions" value={fmtNum(kpis?.totalInteractions.value)} delta={kpis?.totalInteractions.delta} upIsGood={false} loading={isLoading} />
        <KpiCard icon={KPI_ICONS.sources} label="Unique source IPs" value={fmtNum(kpis?.uniqueSources.value)} delta={kpis?.uniqueSources.delta} upIsGood={false} loading={isLoading} />
        <KpiCard icon={KPI_ICONS.sessions} tone="neutral" label="Active sessions" value={fmtNum(kpis?.activeSessions.value)} loading={isLoading} hint={<span className="text-xs text-ink-faint">live right now</span>} />
        <KpiCard icon={KPI_ICONS.indicators} label="Identified indicators" value={fmtNum(kpis?.indicators.value)} delta={kpis?.indicators.delta} loading={isLoading} />
        <KpiCard icon={KPI_ICONS.techniques} tone="neutral" label="ATT&CK techniques" value={fmtNum(kpis?.techniquesObserved.value)} delta={kpis?.techniquesObserved.delta} upIsGood={false} loading={isLoading} />
      </div>

      {/* Trends + protocol */}
      <div className="mb-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader
            title="Activity trends"
            subtitle={`Interaction volume and unique source activity · ${RANGE_LABELS[range].toLowerCase()}`}
          />
          <div className="px-3 pb-4">
            {isLoading || !data ? <Skeleton className="mx-2 h-56" /> : <ActivityTrendChart data={data.activityTrend} />}
          </div>
        </Card>
        <Card className="xl:col-span-4">
          <CardHeader title="Protocol distribution" subtitle="Observed activity per simulated service" />
          <div className="px-5 pb-5">
            {isLoading || !data ? (
              <Skeleton className="h-40" />
            ) : (
              <>
                <HBarList
                  items={PROTOCOL_ORDER.map((p) => {
                    const slice = data.protocolDistribution.find((s) => s.protocol === p);
                    return { label: PROTOCOL_META[p].label, value: slice?.count ?? 0 };
                  })}
                />
                <div className="mt-4 flex items-center justify-between border-t border-line-subtle pt-3 text-[13px]">
                  <span className="text-ink-muted">Total</span>
                  <span className="font-semibold tabular-nums text-ink">
                    {fmtCompact(data.protocolDistribution.reduce((s, x) => s + x.count, 0))}
                  </span>
                </div>
              </>
            )}
          </div>
        </Card>
      </div>

      {/* Geo + recent interactions */}
      <div className="mb-4 grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-4">
          <CardHeader title="Geographic distribution" subtitle="Approximate source attribution — not proof of origin" />
          <div className="px-5 pb-5">
            {isLoading || !data ? <Skeleton className="h-52" /> : <WorldMap buckets={data.geoDistribution} />}
            {data && data.geoDistribution.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-line-subtle pt-3 text-xs text-ink-muted">
                {data.geoDistribution.slice(0, 4).map((g) => (
                  <span key={g.countryCode}>
                    <span className="font-medium text-ink">{g.country}</span> {fmtCompact(g.count)}
                  </span>
                ))}
              </div>
            )}
          </div>
        </Card>
        <Card className="xl:col-span-8">
          <CardHeader
            title="Recent interactions"
            subtitle="Latest sessions across all sensors"
            actions={
              <Button size="sm" variant="ghost" onClick={() => navigate('/sessions')}>
                View all
              </Button>
            }
          />
          {isLoading || !data ? (
            <div className="px-5 pb-5">
              <CardSkeleton height="h-64" />
            </div>
          ) : (
            <RecentSessionsTable rows={data.recentSessions} onSelect={(id) => navigate(`/sessions?id=${id}`)} />
          )}
        </Card>
      </div>

      {/* Sensor health + techniques */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader
            title="Honeypot health"
            subtitle="Availability, volume and heartbeats per sensor"
            actions={
              <Button size="sm" variant="ghost" onClick={() => navigate('/honeypots')}>
                Manage
              </Button>
            }
          />
          <div className="px-2 pb-3">
            {isLoading || !data ? (
              <Skeleton className="mx-3 h-40" />
            ) : (
              <div className="divide-y divide-line-subtle">
                {data.sensorHealth.map((s) => {
                  const dot = s.status === 'online' ? 'bg-success' : s.status === 'degraded' ? 'bg-warning' : 'bg-danger';
                  return (
                    <button
                      key={s.sensorId}
                      onClick={() => navigate('/honeypots')}
                      className="flex w-full items-center gap-3 px-3 py-2.5 text-left transition-colors hover:bg-[#F8F9FB]"
                    >
                      <span className={`h-2 w-2 shrink-0 rounded-full ${dot}`} />
                      <span className="w-36 shrink-0 truncate text-[13px] font-medium text-ink">{s.name}</span>
                      <span className="w-20 shrink-0">
                        <ProtocolTag protocol={s.protocol} />
                      </span>
                      <span className="hidden flex-1 text-xs text-ink-faint sm:block">{s.segment}</span>
                      <span className="w-16 text-right text-[13px] tabular-nums text-ink">{s.uptimePct.toFixed(2)}%</span>
                      <span className="hidden w-24 text-right text-[13px] tabular-nums text-ink-muted sm:block">{fmtNum(s.events24h)} events</span>
                      <span className="w-20 text-right text-xs text-ink-faint">{timeAgo(s.lastHeartbeat)}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </Card>
        <Card className="xl:col-span-4">
          <CardHeader
            title="Top observed techniques"
            subtitle="MITRE ATT&CK frequency in range"
            actions={
              <Button size="sm" variant="ghost" onClick={() => navigate('/attack')}>
                Matrix
              </Button>
            }
          />
          <div className="px-5 pb-5">
            {isLoading || !data ? (
              <Skeleton className="h-48" />
            ) : (
              <div className="flex flex-col gap-3">
                {data.topTechniques.map((t) => (
                  <div key={t.techniqueId} className="flex items-center gap-3">
                    <div className="min-w-0 flex-1">
                      <TechniqueChip id={t.techniqueId} />
                      <p className="mt-1 truncate text-[13px] text-ink">{t.name}</p>
                    </div>
                    <div className="text-right">
                      <div className="text-[13px] font-semibold tabular-nums text-ink">{fmtNum(t.count)}</div>
                      <div className="text-[11px] text-ink-faint">{t.confidence}% conf.</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Card>
      </div>
    </>
  );
}

const RECENT_COLUMNS: ColumnDef<RecentSessionRow, unknown>[] = [
  {
    id: 'timestamp',
    header: 'Time',
    meta: { label: 'Time', sortable: false },
    cell: ({ row }) => (
      <div>
        <div className="text-[13px] text-ink">{timeAgo(row.original.timestamp)}</div>
        <div className="mono text-[11px] text-ink-faint">{row.original.timestamp.slice(11, 19)} UTC</div>
      </div>
    ),
  },
  {
    id: 'sourceIp',
    header: 'Source',
    meta: { label: 'Source' },
    cell: ({ row }) => <SourceCell ip={row.original.sourceIp} countryCode={row.original.countryCode} />,
  },
  {
    id: 'protocol',
    header: 'Protocol',
    meta: { label: 'Protocol' },
    cell: ({ row }) => <ProtocolTag protocol={row.original.protocol} />,
  },
  {
    id: 'sensorId',
    header: 'Sensor',
    meta: { label: 'Sensor' },
    cell: ({ row }) => <span className="mono text-[12px] text-ink-muted">{row.original.sensorId}</span>,
  },
  {
    id: 'classification',
    header: 'Observed behavior',
    meta: { label: 'Observed behavior' },
    cell: ({ row }) => <span className="block max-w-[220px] truncate text-[13px] text-ink">{row.original.classification}</span>,
  },
  {
    id: 'severity',
    header: 'Severity',
    meta: { label: 'Severity', align: 'center' },
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
  },
  {
    id: 'investigationStatus',
    header: 'Status',
    meta: { label: 'Status', align: 'center' },
    cell: ({ row }) => <StatusBadge status={row.original.investigationStatus} />,
  },
];

function RecentSessionsTable({ rows, onSelect }: { rows: RecentSessionRow[]; onSelect: (id: string) => void }) {
  return (
    <DataTable
      columns={RECENT_COLUMNS}
      data={rows}
      getRowId={(row) => row.id}
      onRowClick={(row) => onSelect(row.id)}
      emptyTitle="No interactions observed yet"
      emptyHint="New sessions will appear here as sensors report activity."
    />
  );
}
