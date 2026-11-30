import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { ColumnDef } from '@tanstack/react-table';
import { Download, FileJson, FileSpreadsheet, Globe2 } from 'lucide-react';
import type { SourceIntel } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { DataTable } from '@/components/ui/DataTable';
import { Drawer } from '@/components/ui/Overlay';
import { InlineSpinner } from '@/components/ui/Feedback';
import { Meter } from '@/components/ui/Progress';
import { PageHeader, ProtocolTag, RiskMeter, SourceCell, StatRow } from '@/components/shared';
import { useIndicators, useOverview, useSessions, useSources } from '@/api/hooks';
import { fmtDate, fmtNum, timeAgo } from '@/lib/format';
import { downloadFile } from '@/lib/api';
import { useToast } from '@/lib/toast';
import { SEVERITY_META } from '@/lib/constants';

export default function ThreatIntelPage() {
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState('sessions');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<SourceIntel | null>(null);
  const { toast } = useToast();

  const { data: overview } = useOverview('24h');
  const { data: highConf } = useIndicators({ minConfidence: 70, status: 'active', pageSize: 1 });

  useEffect(() => {
    const t = window.setTimeout(() => {
      setQuery(queryInput);
      setPage(1);
    }, 250);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const { data, isLoading } = useSources({ q: query || undefined, sort, order: 'desc', page, pageSize: 15 });

  async function exportFile(kind: 'csv' | 'stix') {
    try {
      if (kind === 'csv') await downloadFile('/api/export/indicators.csv', 'indicators.csv');
      else await downloadFile('/api/export/indicators.stix', 'indicators.stix.json');
      toast(kind === 'csv' ? 'Indicator CSV downloaded.' : 'STIX 2.1 bundle downloaded.');
    } catch {
      toast('Export failed.');
    }
  }

  return (
    <>
      <PageHeader
        title="Threat Intelligence"
        subtitle="Source reputation, ASN metadata and approximate attribution"
        actions={
          <>
            <Button icon={<FileSpreadsheet className="h-4 w-4" />} onClick={() => void exportFile('csv')}>
              Export CSV
            </Button>
            <Button icon={<FileJson className="h-4 w-4" />} onClick={() => void exportFile('stix')}>
              Export STIX
            </Button>
          </>
        }
      />

      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard label="Unique sources · 24h" value={overview ? fmtNum(overview.kpis.uniqueSources.value) : '…'} hint={overview ? `${fmtNum(overview.kpis.totalInteractions.value)} interactions observed` : ''} />
        <StatCard label="Active indicators" value={overview ? fmtNum(overview.kpis.indicators.value) : '…'} hint="under IOC management" />
        <StatCard label="High-confidence IOCs" value={highConf ? fmtNum(highConf.total) : '…'} hint="confidence ≥ 70" />
        <StatCard label="Correlation engine" value="On" hint="first/last-seen tracking enabled" tone="success" />
      </div>

      <Card>
        <CardHeader
          title="Source addresses"
          subtitle="Reputation is inferred from observed behavior and synthetic blocklist syncs"
          actions={
            <input
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Search IP, ISP, country…"
              className="h-9 w-56 rounded-lg border border-line bg-white px-3 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
            />
          }
        />
        <DataTable
          columns={SOURCE_COLUMNS(setSort, sort)}
          data={data?.items ?? []}
          isLoading={isLoading}
          getRowId={(row) => row.ip}
          onRowClick={(row) => setSelected(row)}
          page={data?.page}
          pageSize={data?.pageSize}
          total={data?.total}
          onPageChange={setPage}
          emptyTitle="No sources match"
        />
      </Card>

      <Drawer
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.ip ?? ''}
        subtitle={selected ? `${selected.geo.city}, ${selected.geo.country}` : ''}
      >
        {selected && <SourceDetail source={selected} />}
      </Drawer>
    </>
  );
}

function StatCard({ label, value, hint, tone = 'default' }: { label: string; value: string; hint?: string; tone?: 'default' | 'success' }) {
  return (
    <Card padded>
      <div className="text-[13px] text-ink-muted">{label}</div>
      <div className={`mt-1 text-[26px] font-semibold leading-8 tabular-nums ${tone === 'success' ? 'text-success' : 'text-ink'}`}>{value}</div>
      {hint && <div className="mt-0.5 text-xs text-ink-faint">{hint}</div>}
    </Card>
  );
}

function SOURCE_COLUMNS(setSort: (id: string) => void, activeSort: string): ColumnDef<SourceIntel, unknown>[] {
  const sortHeader = (id: string, label: string) => (
    <button onClick={() => setSort(id)} className={`inline-flex items-center gap-1 hover:text-ink ${activeSort === id ? 'text-ink' : ''}`}>
      {label}
    </button>
  );
  return [
    {
      id: 'ip',
      header: 'Source IP',
      meta: { label: sortHeader('ip', 'Source IP') },
      cell: ({ row }) => <SourceCell ip={row.original.ip} countryCode={row.original.geo.countryCode} sublabel={`${row.original.geo.city}, ${row.original.geo.country}`} />,
    },
    {
      id: 'asn',
      header: 'ASN / ISP',
      meta: { label: 'ASN / ISP' },
      cell: ({ row }) => (
        <div>
          <div className="mono text-[12px] text-ink">{row.original.geo.asn}</div>
          <div className="text-xs text-ink-faint">{row.original.geo.isp}</div>
        </div>
      ),
    },
    {
      id: 'reputation',
      header: 'Reputation',
      meta: { label: sortHeader('score', 'Reputation') },
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[#E9EDF2]">
            <div
              className={`h-full rounded-full ${row.original.reputation.score >= 75 ? 'bg-danger' : row.original.reputation.score >= 50 ? 'bg-warning' : 'bg-accent-500'}`}
              style={{ width: `${row.original.reputation.score}%` }}
            />
          </div>
          <span className="text-xs font-semibold tabular-nums text-ink">{row.original.reputation.score}</span>
        </div>
      ),
    },
    {
      id: 'sessions',
      header: 'Sessions',
      meta: { label: sortHeader('sessions', 'Sessions'), align: 'right' },
      cell: ({ row }) => (
        <div>
          <div className="text-[13px] font-medium tabular-nums text-ink">{fmtNum(row.original.totalSessions)}</div>
          {row.original.criticalSessions > 0 && (
            <div className="text-[11px] text-danger">{row.original.criticalSessions} high-sev</div>
          )}
        </div>
      ),
    },
    {
      id: 'classification',
      header: 'Dominant behavior',
      meta: { label: 'Dominant behavior' },
      cell: ({ row }) => <span className="block max-w-[200px] truncate text-[13px] text-ink-muted">{row.original.topClassification}</span>,
    },
    {
      id: 'lastSeen',
      header: 'Last seen',
      meta: { label: sortHeader('lastSeen', 'Last seen'), align: 'right' },
      cell: ({ row }) => (
        <div>
          <div className="text-[13px] text-ink">{timeAgo(row.original.reputation.lastSeen)}</div>
          <div className="text-[11px] text-ink-faint">since {fmtDate(row.original.reputation.firstSeen)}</div>
        </div>
      ),
    },
  ];
}

function SourceDetail({ source }: { source: SourceIntel }) {
  const { data: related } = useIndicators({ q: source.ip, pageSize: 5 });
  const { data: sessions } = useSessions({ q: source.ip, pageSize: 5, sort: 'startedAt', order: 'desc' });

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-line p-4">
        <div className="flex items-center justify-between">
          <span className="text-[13px] font-semibold text-ink">Reputation</span>
          <RiskMeter value={source.reputation.score} />
        </div>
        <p className="mt-2 text-xs leading-4 text-ink-faint">
          Score 0–100 inferred from observed session volume, severity mix and synthetic blocklist coverage. Higher = more
          likely malicious. Attribution is approximate.
        </p>
        {source.reputation.listings.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-1.5">
            {source.reputation.listings.map((l) => (
              <Badge key={l} tone="danger" dot>{l}</Badge>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-line p-4">
        <StatRow label="Location">{source.geo.city}, {source.geo.country}</StatRow>
        <StatRow label="Coordinates">{source.geo.latitude.toFixed(2)}, {source.geo.longitude.toFixed(2)}</StatRow>
        <StatRow label="ASN"><span className="mono text-[12px]">{source.geo.asn}</span></StatRow>
        <StatRow label="ISP">{source.geo.isp}</StatRow>
        <StatRow label="First seen">{fmtDate(source.reputation.firstSeen)}</StatRow>
        <StatRow label="Last seen">{timeAgo(source.reputation.lastSeen)}</StatRow>
      </div>

      <div className="rounded-xl border border-line p-4">
        <p className="mb-2 text-[13px] font-semibold text-ink">Protocols targeted</p>
        <div className="flex flex-wrap gap-2">
          {source.protocols.map((p) => (
            <ProtocolTag key={p} protocol={p} />
          ))}
        </div>
      </div>

      {related && related.items.length > 0 && (
        <div className="rounded-xl border border-line p-4">
          <p className="mb-2 text-[13px] font-semibold text-ink">Related indicators</p>
          <div className="space-y-2">
            {related.items.map((ind) => (
              <Link key={ind.id} to={`/indicators?q=${encodeURIComponent(ind.value)}`} className="flex items-center justify-between gap-2 rounded-lg border border-line-subtle px-3 py-2 hover:border-accent-200">
                <span className="mono truncate text-[12px] text-ink">{ind.value}</span>
                <Badge tone={SEVERITY_META[ind.severity].tone}>{SEVERITY_META[ind.severity].label}</Badge>
              </Link>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-xl border border-line p-4">
        <p className="mb-2 text-[13px] font-semibold text-ink">Recent sessions</p>
        {sessions && sessions.items.length > 0 ? (
          <div className="space-y-1.5">
            {sessions.items.map((s) => (
              <Link key={s.id} to={`/sessions?id=${s.id}`} className="flex items-center justify-between gap-2 rounded-lg px-2 py-1.5 hover:bg-neutral-soft">
                <span className="mono text-[12px] text-ink">{s.id}</span>
                <span className="truncate text-xs text-ink-muted">{s.classification}</span>
                <span className="text-[11px] text-ink-faint">{timeAgo(s.startedAt)}</span>
              </Link>
            ))}
          </div>
        ) : (
          <p className="text-[13px] text-ink-muted">No recent sessions.</p>
        )}
      </div>

      <div className="flex items-center gap-2 rounded-lg bg-accent-soft px-3 py-2.5 text-[12.5px] text-accent-800">
        <Globe2 className="h-3.5 w-3.5 shrink-0" />
        Geographic attribution is derived from IP registration metadata and may not reflect the true origin.
      </div>
    </div>
  );
}
