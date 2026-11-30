import { useEffect, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { Card, CardHeader } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { DataTable } from '@/components/ui/DataTable';
import { PageHeader } from '@/components/shared';
import { useAuditLogs } from '@/api/hooks';
import { fmtDateTime } from '@/lib/format';
import type { AuditLog } from '@honeypot/shared';

export default function AuditLogsPage() {
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setQuery(queryInput);
      setPage(1);
    }, 250);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const { data, isLoading } = useAuditLogs({ q: query || undefined, page, pageSize: 15 });

  const columns: ColumnDef<AuditLog, unknown>[] = [
    {
      id: 'at',
      header: 'Time',
      meta: { label: 'Time', sortable: false },
      cell: ({ row }) => (
        <div>
          <div className="text-[13px] text-ink">{fmtDateTime(row.original.at)}</div>
        </div>
      ),
    },
    {
      id: 'actor',
      header: 'Actor',
      meta: { label: 'Actor' },
      cell: ({ row }) => (
        <span className="text-[13px] font-medium text-ink">{row.original.actor}</span>
      ),
    },
    {
      id: 'action',
      header: 'Action',
      meta: { label: 'Action' },
      cell: ({ row }) => (
        <span className="mono rounded bg-neutral-soft px-2 py-1 text-[11.5px] text-ink-muted">{row.original.action}</span>
      ),
    },
    {
      id: 'target',
      header: 'Target',
      meta: { label: 'Target' },
      cell: ({ row }) => <span className="mono text-[12px] text-ink">{row.original.target}</span>,
    },
    {
      id: 'detail',
      header: 'Detail',
      meta: { label: 'Detail' },
      cell: ({ row }) => <span className="block max-w-[340px] truncate text-[13px] text-ink-muted">{row.original.detail}</span>,
    },
    {
      id: 'outcome',
      header: 'Outcome',
      meta: { label: 'Outcome', align: 'center' },
      cell: ({ row }) => (
        <Badge tone={row.original.outcome === 'success' ? 'success' : 'danger'} dot>
          {row.original.outcome}
        </Badge>
      ),
    },
  ];

  return (
    <>
      <PageHeader title="Audit Logs" subtitle="Workspace configuration and analyst actions" />
      <Card>
        <CardHeader
          title="Activity trail"
          subtitle="Every configuration change and analyst action is recorded"
          actions={
            <input
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="Search actor, action, target…"
              className="h-9 w-64 rounded-lg border border-line bg-white px-3 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
            />
          }
        />
        <DataTable
          columns={columns}
          data={data?.items ?? []}
          isLoading={isLoading}
          getRowId={(row) => row.id}
          page={data?.page}
          pageSize={data?.pageSize}
          total={data?.total}
          onPageChange={setPage}
          emptyTitle="No audit entries match"
        />
      </Card>
    </>
  );
}
