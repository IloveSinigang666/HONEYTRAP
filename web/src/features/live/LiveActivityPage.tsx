import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Pause, Play, Radio, Trash2, Wifi, WifiOff, Zap,
} from 'lucide-react';
import type { Protocol, SecurityEvent, Session, Severity } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/Feedback';
import { Select } from '@/components/ui/Input';
import { Sparkline } from '@/components/charts/Sparkline';
import { PageHeader, SeverityBadge, TechniqueChip } from '@/components/shared';
import { useLiveFeed, liveBus, type LiveStatus } from '@/lib/live';
import { PROTOCOL_META, PROTOCOL_ORDER, SEVERITIES, SEVERITY_META } from '@/lib/constants';
import { fmtClock, fmtNum } from '@/lib/format';
import { useSessions } from '@/api/hooks';

const STATUS_META: Record<LiveStatus, { label: string; dot: string; icon: typeof Wifi }> = {
  open: { label: 'Connected', dot: 'bg-success', icon: Wifi },
  connecting: { label: 'Connecting…', dot: 'bg-warning', icon: Radio },
  closed: { label: 'Reconnecting', dot: 'bg-danger', icon: WifiOff },
};

export default function LiveActivityPage() {
  const navigate = useNavigate();
  const { events, status, loaded } = useLiveFeed(150);
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<SecurityEvent[]>([]);
  const [protocol, setProtocol] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(
    () =>
      events.filter((e) => {
        if (protocol !== 'all' && e.protocol !== protocol) return false;
        if (severity !== 'all' && e.severity !== severity) return false;
        if (query) {
          const q = query.toLowerCase();
          if (!e.sourceIp.includes(q) && !e.summary.toLowerCase().includes(q) && !e.type.includes(q)) return false;
        }
        return true;
      }),
    [events, protocol, severity, query],
  );

  const display = paused ? frozen : filtered;
  const queued = filtered.length - frozen.length;

  function togglePause() {
    if (!paused) setFrozen(filtered);
    setPaused((p) => !p);
  }

  const perMin = events.filter((e) => Date.now() - new Date(e.timestamp).getTime() < 60_000).length;
  const sparkData = useMemo(() => {
    const buckets = new Array(14).fill(0);
    const now = Date.now();
    for (const e of events) {
      const age = now - new Date(e.timestamp).getTime();
      const idx = 13 - Math.floor(age / 30_000);
      if (idx >= 0 && idx < 14) buckets[idx]++;
    }
    return buckets;
  }, [events]);

  return (
    <>
      <PageHeader
        title="Live Activity"
        subtitle="Real-time interaction stream from all sensors"
        actions={
          <>
            <ConnectionPill status={status} />
            <Button variant="secondary" icon={paused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />} onClick={togglePause}>
              {paused ? 'Resume' : 'Pause'}
            </Button>
            <Button
              variant="secondary"
              icon={<Trash2 className="h-4 w-4" />}
              onClick={() => {
                setFrozen([]);
                setPaused(false);
              }}
            >
              Clear
            </Button>
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Feed */}
        <Card className="order-2 xl:order-1 xl:col-span-8">
          <CardHeader
            title="Interaction stream"
            subtitle={paused ? `Paused — ${queued} new event${queued === 1 ? '' : 's'} queued` : 'Newest first · click a row to investigate'}
          />
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
            <Select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="w-32">
              <option value="all">All protocols</option>
              {PROTOCOL_ORDER.map((p) => (
                <option key={p} value={p}>
                  {PROTOCOL_META[p].label}
                </option>
              ))}
            </Select>
            <Select value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-36">
              <option value="all">All severities</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {SEVERITY_META[s].label}
                </option>
              ))}
            </Select>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by IP, type, text…"
              className="h-9 min-w-[180px] flex-1 rounded-lg border border-line bg-white px-3 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus-visible:border-accent focus-visible:ring-2 focus-visible:ring-accent/25"
            />
            <span className="text-xs text-ink-faint">{fmtNum(display.length)} shown</span>
          </div>
          <div className="max-h-[calc(100vh-330px)] min-h-[380px] overflow-y-auto">
            {!loaded ? (
              <div className="px-4 py-10 text-center text-sm text-ink-muted">Connecting to stream…</div>
            ) : display.length === 0 ? (
              <EmptyState
                icon={<Radio className="h-5 w-5" />}
                title="Waiting for live events"
                hint="Events appear here the moment sensors capture them. Adjust filters if you expect activity."
              />
            ) : (
              <ul className="divide-y divide-line-subtle">
                {display.map((event) => (
                  <LiveRow key={event.id} event={event} onClick={() => navigate(`/sessions?id=${event.sessionId}`)} />
                ))}
              </ul>
            )}
          </div>
        </Card>

        {/* Side stats */}
        <div className="order-1 flex flex-col gap-4 xl:order-2 xl:col-span-4">
          <Card padded>
            <div className="flex items-center justify-between">
              <div>
                <p className="text-[13px] text-ink-muted">Events · last 60s</p>
                <p className="mt-1 text-[32px] font-semibold leading-9 tabular-nums text-ink">{fmtNum(perMin)}</p>
              </div>
              <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-accent-soft text-accent-600">
                <Zap className="h-5 w-5" strokeWidth={1.8} />
              </span>
            </div>
            <div className="mt-2">
              <Sparkline data={sparkData} height={44} />
              <p className="mt-1 text-[11px] text-ink-faint">Volume, last 7 minutes (30s buckets)</p>
            </div>
          </Card>

          <LiveProtocolStats events={display} />
          <LiveSeverityStats events={display} />
          <ActiveSessionsCard />
        </div>
      </div>
    </>
  );
}

function ConnectionPill({ status }: { status: LiveStatus }) {
  const meta = STATUS_META[status];
  const Icon = meta.icon;
  return (
    <Badge tone={status === 'open' ? 'success' : status === 'connecting' ? 'warning' : 'danger'} dot>
      <Icon className="h-3 w-3" />
      {meta.label}
    </Badge>
  );
}

function LiveRow({ event, onClick }: { event: SecurityEvent; onClick: () => void }) {
  const Icon = PROTOCOL_META[event.protocol].icon;
  const severityDot =
    event.severity === 'critical' || event.severity === 'high'
      ? 'bg-danger'
      : event.severity === 'medium'
        ? 'bg-warning'
        : 'bg-accent-300';
  return (
    <li>
      <button onClick={onClick} className="flex w-full items-start gap-3 px-4 py-2.5 text-left transition-colors hover:bg-[#F8F9FB]">
        <span className="mono w-14 shrink-0 pt-0.5 text-[11px] text-ink-faint">{fmtClock(event.timestamp)}</span>
        <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-accent-soft text-accent-600">
          <Icon className="h-3.5 w-3.5" strokeWidth={1.8} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <span className={`h-1.5 w-1.5 rounded-full ${severityDot}`} />
            <span className="mono text-[11.5px] text-ink-faint">{event.type}</span>
            <span className="mono text-[11.5px] text-ink-muted">{event.sourceIp}</span>
          </span>
          <span className="mt-0.5 block truncate text-[13px] text-ink">{event.summary}</span>
          {event.techniqueIds.length > 0 && (
            <span className="mt-1 flex flex-wrap gap-1">
              {event.techniqueIds.slice(0, 3).map((tid) => (
                <span key={tid} className="mono rounded bg-neutral-soft px-1.5 py-0.5 text-[10.5px] text-ink-muted">
                  {tid}
                </span>
              ))}
            </span>
          )}
        </span>
      </button>
    </li>
  );
}

function LiveProtocolStats({ events }: { events: SecurityEvent[] }) {
  const counts = useMemo(() => {
    const map = new Map<Protocol, number>();
    for (const e of events) map.set(e.protocol, (map.get(e.protocol) ?? 0) + 1);
    return map;
  }, [events]);
  const total = Math.max(1, events.length);
  return (
    <Card padded>
      <p className="mb-3 text-[13px] font-semibold text-ink">By protocol</p>
      <div className="space-y-2.5">
        {PROTOCOL_ORDER.map((p) => {
          const count = counts.get(p) ?? 0;
          const Icon = PROTOCOL_META[p].icon;
          return (
            <div key={p} className="flex items-center gap-2.5">
              <span className="flex h-6 w-6 items-center justify-center rounded-md bg-accent-soft text-accent-600">
                <Icon className="h-3.5 w-3.5" strokeWidth={1.8} />
              </span>
              <span className="w-14 text-[13px] text-ink-muted">{PROTOCOL_META[p].label}</span>
              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#E9EDF2]">
                <div className="h-full rounded-full bg-accent-600/85" style={{ width: `${(count / total) * 100}%` }} />
              </div>
              <span className="w-10 text-right text-[13px] font-medium tabular-nums text-ink">{fmtNum(count)}</span>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

function LiveSeverityStats({ events }: { events: SecurityEvent[] }) {
  const counts = useMemo(() => {
    const map = new Map<Severity, number>();
    for (const e of events) map.set(e.severity, (map.get(e.severity) ?? 0) + 1);
    return map;
  }, [events]);
  return (
    <Card padded>
      <p className="mb-3 text-[13px] font-semibold text-ink">By severity</p>
      <div className="flex flex-wrap gap-1.5">
        {SEVERITIES.map((s) => {
          const count = counts.get(s) ?? 0;
          if (count === 0) return null;
          return (
            <Badge key={s} tone={SEVERITY_META[s].tone} dot>
              {SEVERITY_META[s].label} · {fmtNum(count)}
            </Badge>
          );
        })}
        {events.length === 0 && <span className="text-[13px] text-ink-muted">No events in view.</span>}
      </div>
    </Card>
  );
}

function ActiveSessionsCard() {
  const { data } = useSessions({ status: 'active', pageSize: 8, sort: 'startedAt', order: 'desc' });
  const [live, setLive] = useState<Session[]>([]);

  useEffect(() => {
    liveBus.start();
    return liveBus.subscribe((msg) => {
      if (msg.kind === 'session-new' && msg.session) {
        const s = msg.session;
        setLive((prev) => [s, ...prev.filter((x) => x.id !== s.id)].slice(0, 8));
      } else if (msg.kind === 'session-close' && msg.session) {
        const id = msg.session.id;
        setLive((prev) => prev.filter((x) => x.id !== id));
      }
    });
  }, []);

  const sessions = useMemo(() => {
    const byId = new Map<string, Session>();
    for (const s of [...live, ...(data?.items ?? [])]) {
      if (!byId.has(s.id)) byId.set(s.id, s);
    }
    return Array.from(byId.values()).slice(0, 8);
  }, [live, data]);

  return (
    <Card padded>
      <p className="mb-3 text-[13px] font-semibold text-ink">Active sessions</p>
      {sessions.length === 0 ? (
        <p className="text-[13px] text-ink-muted">No sessions are open right now.</p>
      ) : (
        <ul className="space-y-2">
          {sessions.map((s) => {
            const Icon = PROTOCOL_META[s.protocol].icon;
            return (
              <li key={s.id} className="flex items-center gap-2.5">
                <span className="flex h-6 w-6 items-center justify-center rounded-md bg-neutral-soft text-ink-muted">
                  <Icon className="h-3.5 w-3.5" strokeWidth={1.8} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="mono block truncate text-[12px] text-ink">{s.id}</span>
                  <span className="mono block truncate text-[11px] text-ink-faint">{s.sourceIp}</span>
                </span>
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    s.severity === 'critical' ? 'bg-danger' : s.severity === 'high' ? 'bg-warning' : 'bg-success'
                  }`}
                  title={SEVERITY_META[s.severity].label}
                />
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
