import { useEffect, useState } from 'react';
import {
  CalendarClock, Gauge, Info, MapPin, ShieldAlert, Timer, Zap,
} from 'lucide-react';
import type { Sensor } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { Drawer } from '@/components/ui/Overlay';
import { Field, Input, Toggle } from '@/components/ui/Input';
import { InlineSpinner } from '@/components/ui/Feedback';
import { IconChip } from '@/components/ui/IconChip';
import { PageHeader, SensorStatusBadge } from '@/components/shared';
import { useSensorMutation, useSensors } from '@/api/hooks';
import { PROTOCOL_META } from '@/lib/constants';
import { fmtDuration, fmtNum, timeAgo } from '@/lib/format';
import { useToast } from '@/lib/toast';

export default function HoneypotsPage() {
  const { data: sensors, isLoading } = useSensors();
  const [editing, setEditing] = useState<Sensor | null>(null);
  const [guideOpen, setGuideOpen] = useState(false);

  const online = sensors?.filter((s) => s.status === 'online' && s.profile.enabled).length ?? 0;
  const degraded = sensors?.filter((s) => s.status === 'degraded').length ?? 0;
  const offline = sensors?.filter((s) => s.status === 'offline').length ?? 0;

  return (
    <>
      <PageHeader
        title="Honeypots"
        subtitle="Sensor inventory, health and simulated service profiles"
        actions={
          <Button variant="secondary" icon={<Info className="h-4 w-4" />} onClick={() => setGuideOpen(true)}>
            Deployment guide
          </Button>
        }
      />

      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <SummaryStat label="Total sensors" value={sensors?.length ?? 0} loading={isLoading} />
        <SummaryStat label="Online" value={online} tone="success" loading={isLoading} />
        <SummaryStat label="Degraded" value={degraded} tone="warning" loading={isLoading} />
        <SummaryStat label="Offline" value={offline} tone="danger" loading={isLoading} />
      </div>

      <div className="mb-4 flex items-start gap-3 rounded-xl border border-warning/25 bg-warning-soft px-4 py-3">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
        <p className="text-[13px] leading-5 text-ink">
          <span className="font-medium">Authorized environments only.</span> Sensors emulate vulnerable services for
          research in isolated lab networks. Restrict sensor egress, and never place a sensor on a production subnet —
          captured commands are stored as inert evidence and are never executed.
        </p>
      </div>

      {isLoading ? (
        <InlineSpinner label="Loading sensors…" />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {sensors?.map((sensor) => (
            <SensorCard key={sensor.id} sensor={sensor} onConfigure={() => setEditing(sensor)} />
          ))}
        </div>
      )}

      {editing && <ProfileDrawer sensor={editing} onClose={() => setEditing(null)} />}

      <Drawer open={guideOpen} onClose={() => setGuideOpen(false)} title="Sensor deployment guide" subtitle="Isolated lab checklist" width="w-[520px]">
        <div className="space-y-4 text-[13px] leading-5 text-ink">
          <p>
            Each sensor binds a simulated service on a dedicated lab address. Deploy with the provided compose file on a
            segmented network with no route to production systems.
          </p>
          <div className="rounded-lg border border-line-subtle bg-[#FAFBFC] p-3">
            <p className="mono whitespace-pre-wrap text-[12px] leading-5 text-ink">
{`# docker-compose.yml (excerpt)
services:
  sensor-ssh:
    image: honeygrid/sensor-ssh:2.4
    networks: [honeynet]
    profiles: ["edge-ssh-01"]
    environment:
      - HG_MANAGER=http://manager:8080
      - HG_REDACT_PASSWORDS=1
networks:
  honeynet:
    internal: true   # no outbound route`}
            </p>
          </div>
          <ul className="list-disc space-y-1.5 pl-5">
            <li>Attach sensors to an <span className="font-medium">internal-only</span> Docker/VLAN network.</li>
            <li>Restrict sensor egress to the manager endpoint only.</li>
            <li>Keep credential redaction enabled (Settings → Privacy).</li>
            <li>Rotate decoy credentials quarterly; they must never match real accounts.</li>
          </ul>
          <div className="flex items-start gap-2 rounded-lg bg-accent-soft px-3 py-2.5 text-[12.5px] text-accent-800">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            In this prototype the profiles below reconfigure the synthetic telemetry generator in real time.
          </div>
        </div>
      </Drawer>
    </>
  );
}

function SummaryStat({ label, value, tone = 'neutral', loading }: { label: string; value: number; tone?: 'neutral' | 'success' | 'warning' | 'danger'; loading?: boolean }) {
  const color = tone === 'success' ? 'text-success' : tone === 'warning' ? 'text-warning' : tone === 'danger' ? 'text-danger' : 'text-ink';
  return (
    <Card padded>
      <div className="text-[13px] text-ink-muted">{label}</div>
      <div className={`mt-1 text-[26px] font-semibold leading-8 tabular-nums ${color}`}>{loading ? '…' : value}</div>
    </Card>
  );
}

function SensorCard({ sensor, onConfigure }: { sensor: Sensor; onConfigure: () => void }) {
  const meta = PROTOCOL_META[sensor.protocol];
  const { mutate } = useSensorMutation();
  const { toast } = useToast();

  return (
    <Card className="flex flex-col">
      <div className="flex items-start justify-between px-5 pb-3 pt-5">
        <div className="flex items-center gap-3">
          <IconChip icon={meta.icon} size="md" />
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-[15px] font-semibold text-ink">{sensor.name}</h3>
              <SensorStatusBadge status={sensor.status} />
            </div>
            <p className="mono mt-0.5 text-[11.5px] text-ink-faint">{sensor.id} · {sensor.version}</p>
          </div>
        </div>
        <Toggle
          checked={sensor.profile.enabled}
          label={`Enable ${sensor.name}`}
          onChange={(v) =>
            mutate(
              { id: sensor.id, body: { enabled: v } },
              { onSuccess: () => toast(`${sensor.name} ${v ? 'enabled' : 'disabled'}.`) },
            )
          }
        />
      </div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-3 border-t border-line-subtle px-5 py-4">
        <SensorStat icon={MapPin} label="Bind address" value={<span className="mono text-[12px]">{sensor.bindAddress}</span>} />
        <SensorStat icon={Gauge} label="Uptime" value={`${sensor.uptimePct.toFixed(2)}%`} />
        <SensorStat icon={Timer} label="Running for" value={fmtDuration(sensor.uptimeSeconds * 1000)} />
        <SensorStat icon={Zap} label="Events (24h)" value={fmtNum(sensor.events24h)} />
      </div>
      <div className="mt-auto border-t border-line-subtle px-5 py-3.5">
        <div className="mb-3 flex items-center gap-2 text-xs text-ink-faint">
          <CalendarClock className="h-3.5 w-3.5" />
          Last heartbeat {timeAgo(sensor.lastHeartbeat)}
          {sensor.status === 'offline' && <Badge tone="danger">stale</Badge>}
        </div>
        <div className="flex items-center justify-between gap-3">
          <span className="mono min-w-0 flex-1 truncate rounded-md bg-[#F5F6F8] px-2 py-1.5 text-[11.5px] text-ink-muted">
            {sensor.profile.banner}
          </span>
          <Button size="sm" onClick={onConfigure}>
            Configure profile
          </Button>
        </div>
      </div>
    </Card>
  );
}

function SensorStat({ icon: Icon, label, value }: { icon: typeof MapPin; label: string; value: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-1.5 text-[11.5px] text-ink-faint">
        <Icon className="h-3 w-3" />
        {label}
      </div>
      <div className="mt-0.5 text-[13px] font-medium text-ink">{value}</div>
    </div>
  );
}

function ProfileDrawer({ sensor, onClose }: { sensor: Sensor; onClose: () => void }) {
  const { mutate, isPending } = useSensorMutation();
  const { toast } = useToast();
  const [form, setForm] = useState({
    banner: sensor.profile.banner,
    osFingerprint: sensor.profile.osFingerprint,
    maxSessions: String(sensor.profile.maxSessions),
    promptDelayMs: String(sensor.profile.promptDelayMs),
    decoyCredentials: sensor.profile.decoyCredentials.join(', '),
    enabled: sensor.profile.enabled,
  });

  useEffect(() => {
    setForm({
      banner: sensor.profile.banner,
      osFingerprint: sensor.profile.osFingerprint,
      maxSessions: String(sensor.profile.maxSessions),
      promptDelayMs: String(sensor.profile.promptDelayMs),
      decoyCredentials: sensor.profile.decoyCredentials.join(', '),
      enabled: sensor.profile.enabled,
    });
  }, [sensor]);

  function save() {
    mutate(
      {
        id: sensor.id,
        body: {
          profile: {
            banner: form.banner,
            osFingerprint: form.osFingerprint,
            maxSessions: Number(form.maxSessions) || sensor.profile.maxSessions,
            promptDelayMs: Number(form.promptDelayMs) || sensor.profile.promptDelayMs,
            decoyCredentials: form.decoyCredentials.split(',').map((s) => s.trim()).filter(Boolean),
            enabled: form.enabled,
          },
        },
      },
      {
        onSuccess: () => {
          toast(`${sensor.name} profile updated.`);
          onClose();
        },
      },
    );
  }

  return (
    <Drawer
      open
      onClose={onClose}
      title={`${sensor.name} — service profile`}
      subtitle={`${PROTOCOL_META[sensor.protocol].label} simulation · ${sensor.segment}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" onClick={save} loading={isPending}>
            Save profile
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Service banner" hint="Presented to connecting clients during handshake.">
          <Input value={form.banner} onChange={(e) => setForm((f) => ({ ...f, banner: e.target.value }))} className="mono text-[12.5px]" />
        </Field>
        <Field label="OS fingerprint">
          <Input value={form.osFingerprint} onChange={(e) => setForm((f) => ({ ...f, osFingerprint: e.target.value }))} />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Max concurrent sessions" hint="8–256">
            <Input type="number" min={8} max={256} value={form.maxSessions} onChange={(e) => setForm((f) => ({ ...f, maxSessions: e.target.value }))} />
          </Field>
          <Field label="Prompt delay (ms)" hint="Human-like response delay">
            <Input type="number" min={0} max={10000} value={form.promptDelayMs} onChange={(e) => setForm((f) => ({ ...f, promptDelayMs: e.target.value }))} />
          </Field>
        </div>
        <Field label="Decoy credentials" hint="Comma-separated usernames that appear to authenticate. Never use real accounts.">
          <Input value={form.decoyCredentials} onChange={(e) => setForm((f) => ({ ...f, decoyCredentials: e.target.value }))} />
        </Field>
        <div className="flex items-center justify-between rounded-lg border border-line px-3.5 py-3">
          <div>
            <p className="text-[13px] font-medium text-ink">Sensor enabled</p>
            <p className="text-xs text-ink-muted">Disabled sensors stop accepting connections.</p>
          </div>
          <Toggle checked={form.enabled} onChange={(v) => setForm((f) => ({ ...f, enabled: v }))} label="Sensor enabled" />
        </div>
      </div>
    </Drawer>
  );
}
