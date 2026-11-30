/** Three-panel session investigation workspace. */

import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ChevronLeft, ChevronRight, Copy, FileText, Fingerprint, Info, Search, ShieldCheck, StickyNote,
} from 'lucide-react';
import type { InvestigationStatus, SecurityEvent } from '@honeypot/shared';
import { Card } from '@/components/ui/Card';
import { Button, IconButton } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { EmptyState, InlineSpinner, Skeleton } from '@/components/ui/Feedback';
import { Select, Textarea } from '@/components/ui/Input';
import { Tabs } from '@/components/ui/Tabs';
import { Drawer } from '@/components/ui/Overlay';
import {
  PageHeader, ProtocolTag, RiskMeter, SanitizedBlock, SeverityBadge, SourceCell, StatusBadge,
  TechniqueChip,
} from '@/components/shared';
import {
  useAddNoteMutation, useSessionDetail, useSessionStatusMutation, useSessions,
} from '@/api/hooks';
import {
  INVESTIGATION_META, PROTOCOL_META, PROTOCOL_ORDER, SEVERITIES, SEVERITY_META,
} from '@/lib/constants';
import { fmtDateTime, fmtDuration, fmtNum, timeAgo, truncate } from '@/lib/format';
import { useToast } from '@/lib/toast';

const STATUS_OPTIONS: InvestigationStatus[] = ['new', 'triage', 'investigating', 'resolved', 'ignored'];

export default function SessionsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get('id');

  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [protocol, setProtocol] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [investigation, setInvestigation] = useState('all');
  const [sort, setSort] = useState('startedAt');
  const [page, setPage] = useState(1);

  useEffect(() => {
    const t = window.setTimeout(() => {
      setQuery(queryInput);
      setPage(1);
    }, 250);
    return () => window.clearTimeout(t);
  }, [queryInput]);

  const { data, isLoading } = useSessions({
    q: query || undefined,
    protocol,
    severity,
    investigation,
    sort,
    order: sort === 'startedAt' ? 'desc' : 'desc',
    page,
    pageSize: 25,
  });
  const { data: detail, isLoading: detailLoading } = useSessionDetail(selectedId);

  function select(id: string | null) {
    setSearchParams(id ? { id } : {}, { replace: true });
  }

  return (
    <>
      <PageHeader title="Sessions" subtitle="Investigate interaction timelines and source intelligence" />
      <div className="flex h-[calc(100vh-215px)] min-h-[520px] gap-4">
        {/* Left: session list */}
        <Card className="hidden w-[300px] shrink-0 flex-col overflow-hidden lg:flex">
          <div className="space-y-2 border-b border-line p-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-faint" />
              <input
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                placeholder="Search ID, IP, behavior…"
                className="h-9 w-full rounded-lg border border-line bg-white pl-9 pr-3 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
              />
            </div>
            <div className="flex gap-2">
              <Select value={protocol} onChange={(e) => { setProtocol(e.target.value); setPage(1); }} className="h-8 flex-1 text-xs" aria-label="Filter by protocol">
                <option value="all">All protocols</option>
                {PROTOCOL_ORDER.map((p) => (
                  <option key={p} value={p}>{PROTOCOL_META[p].label}</option>
                ))}
              </Select>
              <Select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} className="h-8 flex-1 text-xs" aria-label="Filter by severity">
                <option value="all">Severity</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>{SEVERITY_META[s].label}</option>
                ))}
              </Select>
            </div>
            <div className="flex gap-2">
              <Select value={investigation} onChange={(e) => { setInvestigation(e.target.value); setPage(1); }} className="h-8 flex-1 text-xs" aria-label="Filter by investigation status">
                <option value="all">Status</option>
                {STATUS_OPTIONS.map((s) => (
                  <option key={s} value={s}>{INVESTIGATION_META[s].label}</option>
                ))}
              </Select>
              <Select value={sort} onChange={(e) => setSort(e.target.value)} className="h-8 flex-1 text-xs" aria-label="Sort sessions">
                <option value="startedAt">Newest</option>
                <option value="riskScore">Risk score</option>
                <option value="eventCount">Event count</option>
              </Select>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto">
            {isLoading ? (
              <InlineSpinner label="Loading sessions…" />
            ) : (data?.items.length ?? 0) === 0 ? (
              <EmptyState title="No sessions match" hint="Adjust filters or clear the search." />
            ) : (
              <ul className="divide-y divide-line-subtle">
                {data?.items.map((s) => {
                  const active = s.id === selectedId;
                  return (
                    <li key={s.id}>
                      <button
                        onClick={() => select(s.id)}
                        className={`w-full px-3.5 py-3 text-left transition-colors ${active ? 'bg-accent-soft' : 'hover:bg-[#F8F9FB]'}`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className={`mono text-[12px] font-medium ${active ? 'text-accent-800' : 'text-ink'}`}>{s.id}</span>
                          <SeverityBadge severity={s.severity} />
                        </div>
                        <div className="mt-1.5 flex items-center gap-2">
                          <SourceCell ip={s.sourceIp} countryCode={undefined} />
                        </div>
                        <p className="mt-1 truncate text-[12.5px] text-ink-muted">{s.classification}</p>
                        <div className="mt-1.5 flex items-center gap-2 text-[11px] text-ink-faint">
                          <span>{PROTOCOL_META[s.protocol].label}</span>
                          <span>·</span>
                          <span>{timeAgo(s.startedAt)}</span>
                          <span>·</span>
                          <span>{s.eventCount} events</span>
                          {s.status === 'active' && <Badge tone="success" dot>live</Badge>}
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {data && data.total > data.pageSize && (
            <div className="flex items-center justify-between border-t border-line px-3 py-2">
              <span className="text-[11px] text-ink-faint">
                {fmtNum((data.page - 1) * data.pageSize + 1)}–{fmtNum(Math.min(data.total, data.page * data.pageSize))} of {fmtNum(data.total)}
              </span>
              <div className="flex gap-1">
                <IconButton label="Previous page" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))} className="h-7 w-7 disabled:opacity-40">
                  <ChevronLeft className="h-3.5 w-3.5" />
                </IconButton>
                <IconButton label="Next page" disabled={page >= Math.ceil(data.total / data.pageSize)} onClick={() => setPage((p) => p + 1)} className="h-7 w-7 disabled:opacity-40">
                  <ChevronRight className="h-3.5 w-3.5" />
                </IconButton>
              </div>
            </div>
          )}
        </Card>

        {/* Center: timeline */}
        <Card className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {!selectedId ? (
            <EmptyState
              icon={<Fingerprint className="h-5 w-5" />}
              title="Select a session"
              hint="Choose a session from the list to inspect its sanitized timeline, source intelligence and classification."
            />
          ) : detailLoading || !detail ? (
            <div className="space-y-3 p-5">
              <Skeleton className="h-6 w-40" />
              <Skeleton className="h-4 w-64" />
              <Skeleton className="h-32 w-full" />
              <Skeleton className="h-32 w-full" />
            </div>
          ) : (
            <TimelinePanel
              key={detail.session.id}
              sessionId={detail.session.id}
              events={detail.events}
            />
          )}
        </Card>

        {/* Right: intelligence */}
        <Card className="hidden w-[330px] shrink-0 flex-col overflow-hidden xl:flex">
          {!detail ? (
            <EmptyState title="No session selected" />
          ) : (
            <IntelPanel sessionId={detail.session.id} />
          )}
        </Card>
      </div>

      {/* Compact intel drawer for narrow viewports */}
      {detail && <IntelDrawer sessionId={detail.session.id} />}
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Center panel: timeline                                              */
/* ------------------------------------------------------------------ */

function TimelinePanel({ sessionId, events }: { sessionId: string; events: SecurityEvent[] }) {
  const { toast } = useToast();

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b border-line px-5 py-4">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mono text-[15px] font-semibold text-ink">{sessionId}</h2>
          <IconButton
            label="Copy session ID"
            onClick={() => {
              void navigator.clipboard.writeText(sessionId);
              toast('Session ID copied.');
            }}
            className="h-7 w-7"
          >
            <Copy className="h-3.5 w-3.5" />
          </IconButton>
        </div>
        <div className="mt-2 flex items-start gap-2 rounded-lg bg-accent-soft px-3 py-2 text-[12.5px] leading-5 text-accent-800">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          Captured commands and payloads below are inert evidence — they are never executed by the platform.
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
        {events.length === 0 ? (
          <EmptyState title="No events captured yet" hint="This session is still active — events will stream in live." />
        ) : (
          <ol className="relative space-y-4 pl-5 before:absolute before:bottom-2 before:left-[7px] before:top-2 before:w-px before:bg-line">
            {events.map((event, i) => {
              const dot =
                event.severity === 'critical' ? 'bg-danger' : event.severity === 'high' ? 'bg-warning' : 'bg-accent-400';
              return (
                <li key={event.id} className="relative">
                  <span className={`absolute -left-5 top-1.5 h-3.5 w-3.5 rounded-full border-2 border-white ${dot} ${i === 0 ? 'ring-4 ring-accent-100' : ''}`} />
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <span className="mono text-[11px] text-ink-faint">{fmtDateTime(event.timestamp)}</span>
                    <span className="mono rounded bg-neutral-soft px-1.5 py-0.5 text-[10.5px] text-ink-muted">{event.type}</span>
                    <SeverityBadge severity={event.severity} />
                  </div>
                  <p className="mt-1 text-[13.5px] leading-5 text-ink">{event.summary}</p>
                  {Object.keys(event.detail.fields).length > 0 && (
                    <details className="mt-1.5">
                      <summary className="cursor-pointer select-none text-xs font-medium text-accent-600 hover:text-accent-700">
                        Evidence details ({Object.keys(event.detail.fields).length} fields)
                      </summary>
                      <div className="mt-1.5">
                        <SanitizedBlock fields={event.detail.fields} redactedCount={event.detail.redactedCount} />
                      </div>
                    </details>
                  )}
                  {event.techniqueIds.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {event.techniqueIds.map((tid) => (
                        <TechniqueChip key={tid} id={tid} />
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Right panel: intelligence (used inline and in drawer)               */
/* ------------------------------------------------------------------ */

function IntelPanel({ sessionId }: { sessionId: string }) {
  const { data: detail, isLoading } = useSessionDetail(sessionId);
  const { mutate: setStatus } = useSessionStatusMutation();
  const { mutate: addNote, isPending: addingNote } = useAddNoteMutation();
  const { toast } = useToast();
  const [tab, setTab] = useState('overview');
  const [noteDraft, setNoteDraft] = useState('');

  if (isLoading || !detail) return <InlineSpinner label="Loading intelligence…" />;
  const { session, source, relatedIndicators } = detail;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b border-line px-4 pb-3 pt-4">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[13px] font-semibold text-ink">Investigation</span>
          <StatusBadge status={session.investigationStatus} />
        </div>
        <Select
          value={session.investigationStatus}
          onChange={(e) => {
            setStatus({ id: session.id, investigationStatus: e.target.value });
            toast(`Marked ${session.id} as ${INVESTIGATION_META[e.target.value as InvestigationStatus].label}.`);
          }}
          className="mt-2 h-8 text-xs"
          aria-label="Investigation status"
        >
          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>{INVESTIGATION_META[s].label}</option>
          ))}
        </Select>
        <Tabs
          className="mt-3"
          items={[
            { id: 'overview', label: 'Overview' },
            { id: 'notes', label: 'Notes', count: session.analystNotes.length },
            { id: 'iocs', label: 'IOCs', count: relatedIndicators.length },
          ]}
          active={tab}
          onChange={setTab}
        />
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
        {tab === 'overview' && (
          <div className="space-y-5">
            <section>
              <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">
                <ShieldCheck className="h-3.5 w-3.5" /> Source intelligence
              </p>
              <div className="rounded-xl border border-line p-3.5">
                <div className="flex items-center justify-between">
                  <SourceCell ip={session.sourceIp} countryCode={source?.geo.countryCode} />
                  {source && <RiskMeter value={source.reputation.score} />}
                </div>
                <div className="mt-2 space-y-0.5 border-t border-line-subtle pt-2">
                  <IntelRow label="Location" value={source ? `${source.geo.city}, ${source.geo.country}` : 'Unknown'} />
                  <IntelRow label="ASN" value={source ? <span className="mono text-[12px]">{source.geo.asn}</span> : '—'} />
                  <IntelRow label="ISP" value={source?.geo.isp ?? '—'} />
                  <IntelRow label="First seen" value={source ? timeAgo(source.reputation.firstSeen) : '—'} />
                  <IntelRow label="Last seen" value={source ? timeAgo(source.reputation.lastSeen) : '—'} />
                  <IntelRow label="Total sessions" value={source ? fmtNum(source.totalSessions) : '—'} />
                </div>
                {source && source.reputation.listings.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1 border-t border-line-subtle pt-2">
                    {source.reputation.listings.map((l) => (
                      <Badge key={l} tone="danger">{l}</Badge>
                    ))}
                  </div>
                )}
                {!source && (
                  <p className="mt-2 text-xs text-ink-faint">No enrichment record for this source yet.</p>
                )}
              </div>
            </section>

            <section>
              <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">Behavioral classification</p>
              <div className="rounded-xl border border-line p-3.5">
                <p className="text-[13.5px] font-medium text-ink">{session.classification}</p>
                <div className="mt-2 flex items-center justify-between">
                  <span className="text-xs text-ink-muted">Confidence</span>
                  <span className="text-xs font-semibold tabular-nums text-ink">
                    {Math.round(session.classificationConfidence * 100)}%
                  </span>
                </div>
                <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-[#E9EDF2]">
                  <div
                    className="h-full rounded-full bg-accent-600"
                    style={{ width: `${Math.round(session.classificationConfidence * 100)}%` }}
                  />
                </div>
                <p className="mt-2 text-[11.5px] leading-4 text-ink-faint">
                  Inferred from {session.eventCount} observed events. Evidence is factual; classification is probabilistic.
                </p>
                {session.techniqueIds.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-line-subtle pt-2.5">
                    {session.techniqueIds.map((tid) => (
                      <TechniqueChip key={tid} id={tid} />
                    ))}
                  </div>
                )}
              </div>
            </section>

            <section>
              <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">Session</p>
              <div className="rounded-xl border border-line p-3.5">
                <IntelRow label="Sensor" value={<span className="mono text-[12px]">{session.sensorId}</span>} />
                <IntelRow label="Protocol" value={PROTOCOL_META[session.protocol].label} />
                <IntelRow label="Started" value={fmtDateTime(session.startedAt)} />
                <IntelRow label="Duration" value={fmtDuration(session.durationMs)} />
                <IntelRow label="Risk score" value={<RiskMeter value={session.riskScore} />} />
              </div>
            </section>
          </div>
        )}

        {tab === 'notes' && (
          <div className="space-y-3">
            {session.analystNotes.length === 0 && (
              <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-[13px] text-ink-muted">
                No analyst notes yet.
              </p>
            )}
            {session.analystNotes.map((note) => (
              <div key={note.id} className="rounded-xl border border-line p-3.5">
                <div className="flex items-center justify-between">
                  <span className="text-[13px] font-medium text-ink">{note.author}</span>
                  <span className="text-[11px] text-ink-faint">{timeAgo(note.createdAt)}</span>
                </div>
                <p className="mt-1.5 whitespace-pre-wrap text-[13px] leading-5 text-ink-muted">{note.body}</p>
              </div>
            ))}
            <div className="rounded-xl border border-line p-3">
              <Textarea
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                placeholder="Add an analyst note… (visible to your team)"
                rows={3}
              />
              <div className="mt-2 flex justify-end">
                <Button
                  size="sm"
                  variant="primary"
                  disabled={!noteDraft.trim()}
                  loading={addingNote}
                  icon={<StickyNote className="h-3.5 w-3.5" />}
                  onClick={() =>
                    addNote(
                      { id: session.id, body: noteDraft.trim() },
                      {
                        onSuccess: () => {
                          setNoteDraft('');
                          toast('Note added.');
                        },
                      },
                    )
                  }
                >
                  Add note
                </Button>
              </div>
            </div>
          </div>
        )}

        {tab === 'iocs' && (
          <div className="space-y-2">
            {relatedIndicators.length === 0 ? (
              <p className="rounded-xl border border-dashed border-line px-4 py-6 text-center text-[13px] text-ink-muted">
                No indicators correlate with this session.
              </p>
            ) : (
              relatedIndicators.map((ind) => (
                <Link
                  key={ind.id}
                  to={`/indicators?q=${encodeURIComponent(ind.value)}`}
                  className="block rounded-xl border border-line p-3 transition-colors hover:border-accent-200 hover:bg-accent-50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono min-w-0 flex-1 truncate text-[12.5px] text-ink">{truncate(ind.value, 34)}</span>
                    <Badge tone={SEVERITY_META[ind.severity].tone}>{SEVERITY_META[ind.severity].label}</Badge>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-ink-faint">
                    <span>{ind.type} · {fmtNum(ind.occurrenceCount)} occurrences</span>
                    <span>{ind.confidence}% confidence</span>
                  </div>
                </Link>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function IntelRow({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 py-1">
      <span className="text-[12.5px] text-ink-muted">{label}</span>
      <span className="truncate text-right text-[12.5px] font-medium text-ink">{value}</span>
    </div>
  );
}

/** Drawer variant for viewports where the third column is hidden. */
function IntelDrawer({ sessionId }: { sessionId: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="xl:hidden">
      <Button
        variant="secondary"
        className="fixed bottom-5 right-5 z-40 shadow-pop"
        icon={<FileText className="h-4 w-4" />}
        onClick={() => setOpen(true)}
      >
        Session intel
      </Button>
      <Drawer open={open} onClose={() => setOpen(false)} title="Session intelligence" width="w-[420px]">
        <IntelPanel sessionId={sessionId} />
      </Drawer>
    </div>
  );
}
