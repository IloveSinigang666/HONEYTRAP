import { useEffect, useMemo, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Bell, ChevronRight, Search } from 'lucide-react';
import type { NotificationItem, SecurityEvent } from '@honeypot/shared';
import { Dropdown } from '@/components/ui/Dropdown';
import { RangePicker } from '@/components/RangePicker';
import { liveBus, type LiveStatus } from '@/lib/live';
import { session } from '@/lib/session';
import { PAGE_TITLES, SEVERITY_META } from '@/lib/constants';
import { useNotifications, useSensors } from '@/api/hooks';
import { timeAgo } from '@/lib/format';
import { PROTOCOL_META } from '@/lib/constants';

export function Topbar({ onOpenSearch }: { onOpenSearch: () => void }) {
  const location = useLocation();
  const meta = PAGE_TITLES[location.pathname];
  const { data: sensors } = useSensors();
  const { data: notifications } = useNotifications();

  const offline = sensors?.filter((s) => s.status === 'offline').length ?? 0;
  const degraded = sensors?.filter((s) => s.status === 'degraded').length ?? 0;
  const health = offline > 0 ? 'down' : degraded > 0 ? 'degraded' : 'ok';

  return (
    <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-white px-4 lg:px-6">
      {/* Breadcrumb */}
      <nav className="flex min-w-0 items-center gap-1.5 text-[13px]" aria-label="Breadcrumb">
        <span className="text-ink-faint">Workspace</span>
        <ChevronRight className="h-3.5 w-3.5 text-ink-faint" />
        <span className="truncate font-medium text-ink">{meta?.title ?? 'Overview'}</span>
      </nav>

      {/* Search */}
      <div className="mx-auto hidden md:block">
        <button
          onClick={onOpenSearch}
          className="flex h-9 w-[340px] items-center gap-2.5 rounded-lg border border-line bg-[#F7F8FA] px-3 text-[13px] text-ink-faint transition-colors hover:border-accent-200 hover:bg-white"
        >
          <Search className="h-3.5 w-3.5" />
          <span className="flex-1 text-left">Search sessions, IPs, techniques…</span>
          <span className="mono rounded border border-line bg-white px-1.5 py-0.5 text-[10.5px] text-ink-faint">⌘K</span>
        </button>
      </div>

      {/* Right cluster */}
      <div className="ml-auto flex items-center gap-1.5 md:ml-0">
        <div className="hidden lg:block">
          <RangePicker />
        </div>
        <HealthIndicator health={health} offline={offline} degraded={degraded} />
        <NotificationBell items={notifications ?? []} />
        <div className="mx-1 hidden h-6 w-px bg-line lg:block" />
        <button
          onClick={signOut}
          className="hidden h-9 items-center rounded-lg px-3 text-[13px] font-medium text-ink-muted transition-colors hover:bg-neutral-soft hover:text-ink lg:flex"
        >
          Sign out
        </button>
      </div>
    </header>
  );
}

function signOut(): void {
  session.clear();
  window.location.href = '/login';
}

function HealthIndicator({ health, offline, degraded }: { health: 'ok' | 'degraded' | 'down'; offline: number; degraded: number }) {
  const label = health === 'ok' ? 'All systems operational' : health === 'degraded' ? `${degraded} sensor degraded` : `${offline} sensor offline`;
  const dot = health === 'ok' ? 'bg-success' : health === 'degraded' ? 'bg-warning' : 'bg-danger';
  const tone = health === 'ok' ? 'text-ink-muted' : health === 'degraded' ? 'text-warning' : 'text-danger';
  return (
    <Link
      to="/honeypots"
      title={`Sensor health: ${label}`}
      className="hidden h-9 items-center gap-2 rounded-lg border border-line bg-white px-3 text-[13px] transition-colors hover:bg-[#F7F8FA] xl:flex"
    >
      <span className={`relative flex h-2 w-2`}>
        <span className={`absolute inline-flex h-full w-full rounded-full ${dot} opacity-40 ${health !== 'ok' ? 'animate-ping' : ''}`} />
        <span className={`relative inline-flex h-2 w-2 rounded-full ${dot}`} />
      </span>
      <span className={`font-medium ${tone}`}>{label}</span>
    </Link>
  );
}

function NotificationBell({ items }: { items: NotificationItem[] }) {
  const [live, setLive] = useState<NotificationItem[]>([]);
  const [, setStatusTick] = useState<LiveStatus>(liveBus.statusValue);

  useEffect(() => {
    liveBus.start();
    const off = liveBus.subscribe((msg) => {
      if (msg.kind === 'event' && msg.event && (msg.event.severity === 'critical' || msg.event.severity === 'high')) {
        const ev: SecurityEvent = msg.event;
        setLive((prev) =>
          [{ id: ev.id, title: ev.summary, severity: ev.severity, at: ev.timestamp, sessionId: ev.sessionId, protocol: ev.protocol }, ...prev.filter((n) => n.id !== ev.id)].slice(0, 10),
        );
      }
    });
    const offStatus = liveBus.onStatus(() => setStatusTick(liveBus.statusValue));
    return () => {
      off();
      offStatus();
    };
  }, []);

  const merged = useMemo(() => {
    const byId = new Map<string, NotificationItem>();
    for (const n of [...live, ...items]) if (!byId.has(n.id)) byId.set(n.id, n);
    return Array.from(byId.values())
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 8);
  }, [live, items]);

  const urgent = merged.filter((n) => n.severity === 'critical').length;

  return (
    <Dropdown
      panelClassName="w-[380px]"
      trigger={({ toggle }) => (
        <button
          onClick={toggle}
          aria-label={`Notifications (${urgent} critical)`}
          className="relative inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-muted transition-colors hover:bg-neutral-soft hover:text-ink"
        >
          <Bell className="h-4 w-4" />
          {urgent > 0 && (
            <span className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-danger px-1 text-[10px] font-semibold text-white">
              {Math.min(9, urgent)}
            </span>
          )}
        </button>
      )}
    >
      {(close) => (
        <div>
          <p className="px-3 py-2 text-[13px] font-semibold text-ink">Notifications</p>
          <div className="max-h-[320px] overflow-y-auto">
            {merged.length === 0 && <p className="px-3 py-6 text-center text-[13px] text-ink-muted">No high-severity activity yet.</p>}
            {merged.map((n) => (
              <Link
                key={n.id}
                to={`/sessions?id=${n.sessionId}`}
                onClick={close}
                className="block rounded-lg px-3 py-2 transition-colors hover:bg-neutral-soft"
              >
                <div className="flex items-center gap-2">
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${n.severity === 'critical' ? 'bg-danger' : 'bg-warning'}`} />
                  <span className="mono text-[11px] text-ink-faint">{PROTOCOL_META[n.protocol].label}</span>
                  <span className="ml-auto text-[11px] text-ink-faint">{timeAgo(n.at)}</span>
                </div>
                <p className="mt-1 line-clamp-2 text-[13px] leading-5 text-ink">{n.title}</p>
              </Link>
            ))}
          </div>
          <Link
            to="/live"
            onClick={close}
            className="block border-t border-line px-3 py-2.5 text-center text-[13px] font-medium text-accent-600 hover:bg-accent-50"
          >
            View live activity
          </Link>
        </div>
      )}
    </Dropdown>
  );
}
