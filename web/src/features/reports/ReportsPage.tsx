import { useEffect, useState } from 'react';
import { Download, FilePlus2, FileText } from 'lucide-react';
import type { Report, ReportBlock } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/Feedback';
import { Field, Input, Select } from '@/components/ui/Input';
import { Modal } from '@/components/ui/Overlay';
import { Tabs } from '@/components/ui/Tabs';
import { PageHeader } from '@/components/shared';
import { useGenerateReportMutation, useReports } from '@/api/hooks';
import { fmtDateTime } from '@/lib/format';
import { downloadFile } from '@/lib/api';
import { useToast } from '@/lib/toast';

export default function ReportsPage() {
  const [typeFilter, setTypeFilter] = useState('all');
  const { data: reports, isLoading } = useReports(typeFilter === 'all' ? undefined : typeFilter);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [generateOpen, setGenerateOpen] = useState(false);
  const { toast } = useToast();

  const selected = reports?.find((r) => r.id === selectedId) ?? reports?.[0];

  useEffect(() => {
    if (reports && reports.length > 0 && !selectedId) setSelectedId(reports[0].id);
  }, [reports, selectedId]);

  async function download(report: Report) {
    try {
      await downloadFile(`/api/export/report/${report.id}.md`, `${report.id}.md`);
      toast('Report downloaded as Markdown.');
    } catch {
      toast('Download failed.');
    }
  }

  return (
    <>
      <PageHeader
        title="Reports"
        subtitle="Generated daily and weekly activity summaries"
        actions={
          <Button variant="primary" icon={<FilePlus2 className="h-4 w-4" />} onClick={() => setGenerateOpen(true)}>
            Generate report
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[320px_1fr]">
        {/* List */}
        <Card className="flex max-h-[calc(100vh-215px)] flex-col overflow-hidden">
          <div className="border-b border-line p-3">
            <Tabs
              items={[
                { id: 'all', label: 'All' },
                { id: 'daily', label: 'Daily' },
                { id: 'weekly', label: 'Weekly' },
              ]}
              active={typeFilter}
              onChange={setTypeFilter}
            />
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {isLoading ? (
              <p className="px-4 py-8 text-center text-[13px] text-ink-muted">Loading…</p>
            ) : (reports?.length ?? 0) === 0 ? (
              <EmptyState icon={<FileText className="h-5 w-5" />} title="No reports yet" hint="Generate one from the last 7 or 30 days." />
            ) : (
              <ul className="divide-y divide-line-subtle">
                {reports?.map((r) => (
                  <li key={r.id}>
                    <button
                      onClick={() => setSelectedId(r.id)}
                      className={`w-full px-4 py-3 text-left transition-colors ${
                        selected?.id === r.id ? 'bg-accent-soft' : 'hover:bg-[#F8F9FB]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <Badge tone={r.type === 'daily' ? 'accent' : 'info'}>{r.type}</Badge>
                        <span className="text-[11px] text-ink-faint">{fmtDateTime(r.generatedAt)}</span>
                      </div>
                      <p className="mt-1.5 text-[13px] font-medium leading-5 text-ink">{r.title}</p>
                      <p className="mono mt-0.5 text-[11px] text-ink-faint">{r.id}</p>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Card>

        {/* Viewer */}
        <Card className="max-h-[calc(100vh-215px)] overflow-y-auto">
          {!selected ? (
            <EmptyState title="Select a report" hint="Choose a report on the left, or generate a new one." />
          ) : (
            <div className="p-6">
              <div className="mb-6 flex flex-wrap items-start justify-between gap-4 border-b border-line pb-5">
                <div>
                  <h2 className="text-[22px] font-semibold leading-7 tracking-[-0.01em] text-ink">{selected.title}</h2>
                  <p className="mt-1 text-[13px] text-ink-muted">
                    {fmtDateTime(selected.periodStart)} → {fmtDateTime(selected.periodEnd)} · generated {fmtDateTime(selected.generatedAt)}
                  </p>
                </div>
                <Button icon={<Download className="h-4 w-4" />} onClick={() => void download(selected)}>
                  Markdown
                </Button>
              </div>
              <div className="space-y-6">
                {selected.blocks.map((block, i) => (
                  <ReportBlockView key={i} block={block} />
                ))}
              </div>
              <p className="mt-8 border-t border-line pt-4 text-[11.5px] leading-4 text-ink-faint">
                Generated from synthetic telemetry. Evidence references are sanitized; classifications are inferred, not
                confirmed.
              </p>
            </div>
          )}
        </Card>
      </div>

      <GenerateModal open={generateOpen} onClose={() => setGenerateOpen(false)} onCreated={(id) => setSelectedId(id)} />
    </>
  );
}

function ReportBlockView({ block }: { block: ReportBlock }) {
  if (block.kind === 'kpi-row') {
    return (
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {block.items.map((item) => (
          <div key={item.label} className="rounded-xl border border-line p-4">
            <p className="text-[13px] text-ink-muted">{item.label}</p>
            <p className={`mt-1 text-[22px] font-semibold leading-7 tabular-nums ${item.tone === 'negative' ? 'text-danger' : 'text-ink'}`}>
              {item.value}
            </p>
          </div>
        ))}
      </div>
    );
  }
  if (block.kind === 'paragraph') {
    return (
      <section>
        <h3 className="mb-2 text-[18px] font-semibold text-ink">{block.title}</h3>
        <p className="max-w-3xl text-[14px] leading-6 text-ink-muted">{block.text}</p>
      </section>
    );
  }
  if (block.kind === 'table') {
    return (
      <section>
        <h3 className="mb-2 text-[18px] font-semibold text-ink">{block.title}</h3>
        <div className="overflow-x-auto rounded-xl border border-line">
          <table className="w-full text-[13px]">
            <thead>
              <tr className="border-b border-line bg-[#FAFBFC]">
                {block.columns.map((c) => (
                  <th key={c} className="px-3.5 py-2.5 text-left text-xs font-medium text-ink-faint">{c}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, ri) => (
                <tr key={ri} className="border-b border-line-subtle last:border-0">
                  {row.map((cell, ci) => (
                    <td key={ci} className={`px-3.5 py-2.5 ${ci === 0 ? 'mono text-[12px] text-accent-700' : 'text-ink'}`}>
                      {cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    );
  }
  return (
    <section>
      <h3 className="mb-2 text-[18px] font-semibold text-ink">{block.title}</h3>
      <ul className="space-y-1.5">
        {block.items.map((item, i) => (
          <li key={i} className="flex items-start gap-2 text-[14px] leading-6 text-ink-muted">
            <span className="mt-2.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-400" />
            <span className="mono min-w-0 break-all text-[12.5px] text-ink">{item}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function GenerateModal({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const { mutate, isPending } = useGenerateReportMutation();
  const { toast } = useToast();
  const [type, setType] = useState<'daily' | 'weekly'>('daily');
  const [date, setDate] = useState(() => new Date(Date.now() - 86_400_000).toISOString().slice(0, 10));

  function submit() {
    mutate(
      { type, date },
      {
        onSuccess: (report) => {
          toast(`${type === 'daily' ? 'Daily' : 'Weekly'} report generated.`);
          onCreated(report.id);
          onClose();
        },
      },
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Generate report"
      subtitle="Compiles aggregates from the selected period"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit} loading={isPending}>Generate</Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Report type">
          <Select value={type} onChange={(e) => setType(e.target.value as 'daily' | 'weekly')}>
            <option value="daily">Daily summary</option>
            <option value="weekly">Weekly summary</option>
          </Select>
        </Field>
        <Field label={type === 'daily' ? 'Day' : 'Week ending on'} hint={type === 'weekly' ? 'The report covers the 7 days ending on this date.' : 'The report covers this UTC day.'}>
          <Input type="date" value={date} max={new Date().toISOString().slice(0, 10)} onChange={(e) => setDate(e.target.value)} />
        </Field>
      </div>
    </Modal>
  );
}
