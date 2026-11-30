import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { ColumnDef } from '@tanstack/react-table';
import { Crosshair, FileJson, FileSpreadsheet, MoreHorizontal, Plus } from 'lucide-react';
import type { Indicator, IndicatorStatus } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { DataTable, FilterBar } from '@/components/ui/DataTable';
import { Drawer, Modal } from '@/components/ui/Overlay';
import { Dropdown, MenuDivider, MenuItem } from '@/components/ui/Dropdown';
import { Field, Input, Select } from '@/components/ui/Input';
import { Meter } from '@/components/ui/Progress';
import { PageHeader } from '@/components/shared';
import {
  useCreateIndicatorMutation, useIndicatorStatusMutation, useIndicators,
} from '@/api/hooks';
import {
  INDICATOR_TYPES, INDICATOR_TYPE_META, SEVERITIES, SEVERITY_META,
} from '@/lib/constants';
import { fmtDate, fmtNum, timeAgo, truncate } from '@/lib/format';
import { downloadFile } from '@/lib/api';
import { useToast } from '@/lib/toast';

export default function IndicatorsPage() {
  const navigate = useNavigate();
  const { toast } = useToast();

  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [type, setType] = useState('all');
  const [status, setStatus] = useState('all');
  const [minConfidence, setMinConfidence] = useState(0);
  const [sort, setSort] = useState('lastSeen');
  const [page, setPage] = useState(1);
  const [addOpen, setAddOpen] = useState(false);
  const [selected, setSelected] = useState<Indicator | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setQuery(queryInput);
      setPage(1);
    }, 250);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const { data, isLoading } = useIndicators({
    q: query || undefined,
    type,
    status,
    minConfidence,
    sort,
    order: 'desc',
    page,
    pageSize: 15,
  });
  const { mutate: setStatusMutate } = useIndicatorStatusMutation();

  async function exportFile(kind: 'csv' | 'stix') {
    try {
      if (kind === 'csv') await downloadFile('/api/export/indicators.csv', 'indicators.csv');
      else await downloadFile('/api/export/indicators.stix', 'indicators.stix.json');
      toast(kind === 'csv' ? 'CSV downloaded.' : 'STIX 2.1 bundle downloaded.');
    } catch {
      toast('Export failed.');
    }
  }

  function changeStatus(ind: Indicator, next: IndicatorStatus, close?: () => void) {
    setStatusMutate(
      { id: ind.id, status: next },
      { onSuccess: () => toast(`${truncate(ind.value, 28)} marked ${next}.`) },
    );
    close?.();
  }

  const columns: ColumnDef<Indicator, unknown>[] = [
    {
      id: 'value',
      header: 'Indicator',
      meta: { label: 'Indicator' },
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className="mono truncate text-[12.5px] font-medium text-ink" title={row.original.value}>
            {truncate(row.original.value, 44)}
          </div>
          <div className="text-[11px] text-ink-faint">{INDICATOR_TYPE_META[row.original.type].label}</div>
        </div>
      ),
    },
    {
      id: 'severity',
      header: 'Severity',
      meta: { label: 'Severity', align: 'center' },
      cell: ({ row }) => <Badge tone={SEVERITY_META[row.original.severity].tone} dot>{SEVERITY_META[row.original.severity].label}</Badge>,
    },
    {
      id: 'confidence',
      header: 'Confidence',
      meta: { label: 'Confidence', sortable: true },
      cell: ({ row }) => <Meter value={row.original.confidence} />,
    },
    {
      id: 'tags',
      header: 'Tags',
      meta: { label: 'Tags' },
      cell: ({ row }) => (
        <div className="flex max-w-[190px] flex-wrap gap-1">
          {row.original.tags.slice(0, 3).map((t) => (
            <span key={t} className="rounded bg-neutral-soft px-1.5 py-0.5 text-[11px] text-ink-muted">{t}</span>
          ))}
          {row.original.tags.length > 3 && <span className="text-[11px] text-ink-faint">+{row.original.tags.length - 3}</span>}
        </div>
      ),
    },
    {
      id: 'occurrenceCount',
      header: 'Seen',
      meta: { label: 'Seen', sortable: true, align: 'right' },
      cell: ({ row }) => (
        <div>
          <div className="text-[13px] font-medium tabular-nums text-ink">{fmtNum(row.original.occurrenceCount)}</div>
          <div className="text-[11px] text-ink-faint">occurrences</div>
        </div>
      ),
    },
    {
      id: 'firstSeen',
      header: 'First / last seen',
      meta: { label: 'First / last seen', sortable: false },
      cell: ({ row }) => (
        <div>
          <div className="text-[13px] text-ink">{timeAgo(row.original.lastSeen)}</div>
          <div className="text-[11px] text-ink-faint">since {fmtDate(row.original.firstSeen)}</div>
        </div>
      ),
    },
    {
      id: 'status',
      header: 'Status',
      meta: { label: 'Status', align: 'center' },
      cell: ({ row }) => (
        <Badge tone={row.original.status === 'active' ? 'success' : row.original.status === 'retired' ? 'neutral' : 'warning'}>
          {row.original.status === 'false-positive' ? 'False positive' : row.original.status}
        </Badge>
      ),
    },
    {
      id: 'actions',
      header: '',
      meta: { label: '', align: 'right' },
      cell: ({ row }) => (
        <Dropdown
          panelClassName="w-52"
          trigger={({ toggle }) => (
            <button
              onClick={(e) => {
                e.stopPropagation();
                toggle();
              }}
              className="rounded-md p-1.5 text-ink-faint hover:bg-neutral-soft hover:text-ink"
              aria-label="Indicator actions"
            >
              <MoreHorizontal className="h-4 w-4" />
            </button>
          )}
        >
          {(close) => (
            <>
              <MenuItem
                onClick={() => {
                  void navigator.clipboard.writeText(row.original.value);
                  toast('Value copied.');
                  close();
                }}
              >
                Copy value
              </MenuItem>
              <MenuDivider />
              {row.original.status !== 'active' && <MenuItem onClick={() => changeStatus(row.original, 'active', close)}>Set active</MenuItem>}
              {row.original.status !== 'retired' && <MenuItem onClick={() => changeStatus(row.original, 'retired', close)}>Retire indicator</MenuItem>}
              {row.original.status !== 'false-positive' && (
                <MenuItem danger onClick={() => changeStatus(row.original, 'false-positive', close)}>
                  Mark false positive
                </MenuItem>
              )}
            </>
          )}
        </Dropdown>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Indicators"
        subtitle="IOC management with confidence scoring and export"
        actions={
          <>
            <Button icon={<Plus className="h-4 w-4" />} variant="primary" onClick={() => setAddOpen(true)}>
              Add indicator
            </Button>
            <Button icon={<FileSpreadsheet className="h-4 w-4" />} onClick={() => void exportFile('csv')}>
              CSV
            </Button>
            <Button icon={<FileJson className="h-4 w-4" />} onClick={() => void exportFile('stix')}>
              STIX 2.1
            </Button>
          </>
        }
      />

      <Card>
        <FilterBar>
          <input
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            placeholder="Search value or tag…"
            className="h-9 w-64 rounded-lg border border-line bg-white px-3 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
          />
          <Select value={type} onChange={(e) => { setType(e.target.value); setPage(1); }} className="w-40" aria-label="Type">
            <option value="all">All types</option>
            {INDICATOR_TYPES.map((t) => (
              <option key={t} value={t}>{INDICATOR_TYPE_META[t].label}</option>
            ))}
          </Select>
          <Select value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="w-36" aria-label="Status">
            <option value="all">All statuses</option>
            <option value="active">Active</option>
            <option value="retired">Retired</option>
            <option value="false-positive">False positive</option>
          </Select>
          <Select value={String(minConfidence)} onChange={(e) => { setMinConfidence(Number(e.target.value)); setPage(1); }} className="w-40" aria-label="Minimum confidence">
            <option value="0">Any confidence</option>
            <option value="50">≥ 50%</option>
            <option value="70">≥ 70%</option>
            <option value="85">≥ 85%</option>
          </Select>
          <Select value={sort} onChange={(e) => setSort(e.target.value)} className="w-40" aria-label="Sort by">
            <option value="lastSeen">Newest observed</option>
            <option value="confidence">Confidence</option>
            <option value="occurrenceCount">Occurrences</option>
            <option value="firstSeen">First seen</option>
          </Select>
        </FilterBar>
        <DataTable
          columns={columns}
          data={data?.items ?? []}
          isLoading={isLoading}
          getRowId={(row) => row.id}
          onRowClick={(row) => setSelected(row)}
          page={data?.page}
          pageSize={data?.pageSize}
          total={data?.total}
          onPageChange={setPage}
          emptyTitle="No indicators match"
          emptyHint="Adjust filters, or add an indicator manually."
        />
      </Card>

      <AddIndicatorModal open={addOpen} onClose={() => setAddOpen(false)} />

      <Drawer
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? truncate(selected.value, 40) : ''}
        subtitle={selected ? INDICATOR_TYPE_META[selected.type].label : ''}
      >
        {selected && (
          <div className="space-y-4">
            <div className="rounded-xl border border-line p-4">
              <div className="flex items-center justify-between">
                <span className="text-[13px] font-semibold text-ink">Confidence</span>
                <Meter value={selected.confidence} />
              </div>
              <div className="mt-3 space-y-1">
                <Row label="Severity" value={SEVERITY_META[selected.severity].label} />
                <Row label="Status" value={selected.status} />
                <Row label="Occurrences" value={fmtNum(selected.occurrenceCount)} />
                <Row label="First seen" value={fmtDate(selected.firstSeen)} />
                <Row label="Last seen" value={timeAgo(selected.lastSeen)} />
                <Row label="Sources" value={selected.sources.join(', ')} />
              </div>
            </div>
            {selected.relatedTechniqueIds.length > 0 && (
              <div className="rounded-xl border border-line p-4">
                <p className="mb-2 text-[13px] font-semibold text-ink">Related ATT&CK techniques</p>
                <div className="flex flex-wrap gap-1.5">
                  {selected.relatedTechniqueIds.map((tid) => (
                    <button
                      key={tid}
                      onClick={() => navigate(`/attack?focus=${tid}`)}
                      className="mono rounded-md border border-line bg-white px-2 py-1 text-[12px] font-medium text-accent-700 hover:bg-accent-50"
                    >
                      {tid}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div className="rounded-xl border border-line p-4">
              <p className="mb-2 text-[13px] font-semibold text-ink">Lifecycle</p>
              <div className="flex flex-wrap gap-2">
                {selected.status !== 'active' && (
                  <Button size="sm" onClick={() => changeStatus(selected, 'active')}>Set active</Button>
                )}
                {selected.status !== 'retired' && (
                  <Button size="sm" onClick={() => changeStatus(selected, 'retired')}>Retire</Button>
                )}
                {selected.status !== 'false-positive' && (
                  <Button size="sm" variant="danger" onClick={() => changeStatus(selected, 'false-positive')}>
                    False positive
                  </Button>
                )}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-3 py-1">
      <span className="text-[12.5px] text-ink-muted">{label}</span>
      <span className="truncate text-right text-[12.5px] font-medium text-ink">{value}</span>
    </div>
  );
}

function AddIndicatorModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { mutate, isPending } = useCreateIndicatorMutation();
  const { toast } = useToast();
  const [form, setForm] = useState({ type: 'ip', value: '', confidence: '70', severity: 'medium', tags: '' });

  function submit() {
    mutate(
      {
        type: form.type,
        value: form.value.trim(),
        confidence: Number(form.confidence) || 60,
        severity: form.severity,
        tags: form.tags.split(',').map((t) => t.trim()).filter(Boolean),
      },
      {
        onSuccess: () => {
          toast('Indicator created.');
          setForm({ type: 'ip', value: '', confidence: '70', severity: 'medium', tags: '' });
          onClose();
        },
      },
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add indicator"
      subtitle="Manually registered IOC — correlation starts immediately"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit} loading={isPending} disabled={!form.value.trim()} icon={<Crosshair className="h-4 w-4" />}>
            Create indicator
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Type">
            <Select value={form.type} onChange={(e) => setForm((f) => ({ ...f, type: e.target.value }))}>
              {INDICATOR_TYPES.map((t) => (
                <option key={t} value={t}>{INDICATOR_TYPE_META[t].label}</option>
              ))}
            </Select>
          </Field>
          <Field label="Severity">
            <Select value={form.severity} onChange={(e) => setForm((f) => ({ ...f, severity: e.target.value }))}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{SEVERITY_META[s].label}</option>
              ))}
            </Select>
          </Field>
        </div>
        <Field label="Value" hint={form.type === 'ip' ? 'IPv4 address observed by a sensor.' : 'Exact value as observed.'}>
          <Input
            value={form.value}
            onChange={(e) => setForm((f) => ({ ...f, value: e.target.value }))}
            placeholder={form.type === 'ip' ? '185.220.101.34' : form.type === 'domain' ? 'example-c2.net' : '…'}
            className="mono text-[12.5px]"
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Confidence (0–100)">
            <Input type="number" min={0} max={100} value={form.confidence} onChange={(e) => setForm((f) => ({ ...f, confidence: e.target.value }))} />
          </Field>
          <Field label="Tags" hint="Comma-separated">
            <Input value={form.tags} onChange={(e) => setForm((f) => ({ ...f, tags: e.target.value }))} placeholder="bruteforce, ssh" />
          </Field>
        </div>
      </div>
    </Modal>
  );
}
