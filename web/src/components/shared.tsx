/** Domain presentation components shared across feature pages. */

import type { LucideIcon } from 'lucide-react';
import { Link } from 'react-router-dom';
import { TrendingDown, TrendingUp } from 'lucide-react';
import type {
  InvestigationStatus, KpiDelta, Protocol, SensorStatus, Severity,
} from '@honeypot/shared';
import { Badge } from '@/components/ui/Badge';
import { Card } from '@/components/ui/Card';
import { IconChip, type ChipTone } from '@/components/ui/IconChip';
import {
  INVESTIGATION_META, PROTOCOL_META, SENSOR_STATUS_META, SEVERITY_META,
} from '@/lib/constants';
import { fmtDelta, fmtNum } from '@/lib/format';

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[26px] font-semibold leading-8 tracking-[-0.01em] text-ink">{title}</h1>
        {subtitle && <p className="mt-1 text-sm leading-5 text-ink-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/* ---------------- Badges ---------------- */

export function SeverityBadge({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity];
  return (
    <Badge tone={meta.tone} dot>
      {meta.label}
    </Badge>
  );
}

export function StatusBadge({ status }: { status: InvestigationStatus }) {
  const meta = INVESTIGATION_META[status];
  return <Badge tone={meta.tone}>{meta.label}</Badge>;
}

export function SensorStatusBadge({ status }: { status: SensorStatus }) {
  const meta = SENSOR_STATUS_META[status];
  return (
    <Badge tone={meta.tone} dot>
      {meta.label}
    </Badge>
  );
}

export function ProtocolTag({ protocol, sublabel }: { protocol: Protocol; sublabel?: string }) {
  const meta = PROTOCOL_META[protocol];
  const Icon = meta.icon;
  return (
    <span className="inline-flex items-center gap-2">
      <span className="inline-flex h-6 w-6 items-center justify-center rounded-md bg-accent-soft text-accent-600">
        <Icon className="h-3.5 w-3.5" strokeWidth={1.8} />
      </span>
      <span>
        <span className="text-[13px] font-medium text-ink">{meta.label}</span>
        {sublabel && <span className="block text-xs text-ink-faint">{sublabel}</span>}
      </span>
    </span>
  );
}

export function SourceCell({ ip, countryCode, sublabel }: { ip: string; countryCode?: string; sublabel?: string }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span className="inline-flex h-5 min-w-[26px] items-center justify-center rounded bg-neutral-soft px-1 font-mono text-[10.5px] font-medium tracking-tight text-ink-muted">
        {countryCode ?? '··'}
      </span>
      <span>
        <span className="mono text-ink">{ip}</span>
        {sublabel && <span className="block text-xs text-ink-faint">{sublabel}</span>}
      </span>
    </span>
  );
}

export function TechniqueChip({ id, name, onClick }: { id: string; name?: string; onClick?: () => void }) {
  const content = (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border border-line bg-white px-2 py-0.5 transition-colors ${
        onClick ? 'cursor-pointer hover:border-accent-300 hover:bg-accent-50' : ''
      }`}
    >
      <span className="mono font-medium text-accent-700">{id}</span>
      {name && <span className="max-w-[220px] truncate text-xs text-ink-muted">{name}</span>}
    </span>
  );
  if (onClick) return <button onClick={onClick}>{content}</button>;
  return <Link to={`/attack?focus=${encodeURIComponent(id)}`}>{content}</Link>;
}

/* ---------------- Meters & deltas ---------------- */

export function RiskMeter({ value }: { value: number }) {
  const tone = value >= 75 ? 'text-danger' : value >= 45 ? 'text-warning' : 'text-success';
  const bar = value >= 75 ? 'bg-danger' : value >= 45 ? 'bg-warning' : 'bg-success';
  return (
    <span className="inline-flex items-center gap-2">
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-[#E9EDF2]">
        <span className={`block h-full rounded-full ${bar}`} style={{ width: `${Math.min(100, Math.max(3, value))}%` }} />
      </span>
      <span className={`text-xs font-semibold tabular-nums ${tone}`}>{value}</span>
    </span>
  );
}

export function DeltaPill({
  delta,
  upIsGood = true,
  suffix = 'vs previous',
}: {
  delta: KpiDelta;
  upIsGood?: boolean;
  suffix?: string;
}) {
  if (delta.direction === 'flat') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-ink-faint">
        <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-neutral-soft text-[9px] font-bold text-ink-muted">–</span>
        {suffix}
      </span>
    );
  }
  const good = delta.direction === 'up' ? upIsGood : !upIsGood;
  const Icon = delta.direction === 'up' ? TrendingUp : TrendingDown;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs">
      <span
        className={`inline-flex h-4.5 w-4.5 items-center justify-center rounded-full ${
          good ? 'bg-success-soft text-success' : 'bg-danger-soft text-danger'
        } h-[18px] w-[18px]`}
      >
        <Icon className="h-2.5 w-2.5" strokeWidth={2.5} />
      </span>
      <span className={`font-medium tabular-nums ${good ? 'text-success' : 'text-danger'}`}>{fmtDelta(delta.value)}</span>
      <span className="text-ink-faint">{suffix}</span>
    </span>
  );
}

/* ---------------- KPI card ---------------- */

export function KpiCard({
  icon,
  tone = 'accent',
  label,
  value,
  delta,
  upIsGood = true,
  hint,
  loading = false,
}: {
  icon: LucideIcon;
  tone?: ChipTone;
  label: string;
  value: string;
  delta?: KpiDelta;
  upIsGood?: boolean;
  hint?: React.ReactNode;
  loading?: boolean;
}) {
  return (
    <Card padded className="flex flex-col justify-between gap-4">
      <div className="flex items-start justify-between">
        <IconChip icon={icon} tone={tone} />
      </div>
      <div>
        {loading ? (
          <div className="mb-1.5 h-8 w-20 animate-pulse rounded-lg bg-neutral-soft" />
        ) : (
          <div className="text-[26px] font-semibold leading-8 tracking-[-0.01em] tabular-nums text-ink">{value}</div>
        )}
        <div className="mt-0.5 text-[13px] leading-5 text-ink-muted">{label}</div>
      </div>
      <div className="min-h-[20px]">{!loading && delta && <DeltaPill delta={delta} upIsGood={upIsGood} />}{hint}</div>
    </Card>
  );
}

/* ---------------- Sanitized evidence ---------------- */

export function SanitizedBlock({
  fields,
  redactedCount,
}: {
  fields: Record<string, string>;
  redactedCount: number;
}) {
  const entries = Object.entries(fields);
  if (entries.length === 0) return null;
  return (
    <div className="rounded-lg border border-line-subtle bg-[#FAFBFC]">
      <div className="flex items-center justify-between border-b border-line-subtle px-3 py-1.5">
        <span className="text-[11px] font-medium uppercase tracking-wider text-ink-faint">Sanitized evidence</span>
        {redactedCount > 0 && (
          <span className="rounded bg-warning-soft px-1.5 py-0.5 text-[10.5px] font-medium text-warning">
            {redactedCount} field{redactedCount === 1 ? '' : 's'} redacted
          </span>
        )}
      </div>
      <dl className="divide-y divide-line-subtle px-3">
        {entries.map(([k, v]) => (
          <div key={k} className="flex items-start gap-3 py-1.5">
            <dt className="w-28 shrink-0 text-[12px] text-ink-faint">{k}</dt>
            <dd className={`mono min-w-0 flex-1 break-words whitespace-pre-wrap ${v === '[REDACTED]' ? 'text-danger' : 'text-ink'}`}>
              {v}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function StatRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <span className="text-[13px] text-ink-muted">{label}</span>
      <span className="text-right text-[13px] font-medium text-ink">{children}</span>
    </div>
  );
}

export function CountValue({ value }: { value: number }) {
  return <span className="tabular-nums">{fmtNum(value)}</span>;
}
