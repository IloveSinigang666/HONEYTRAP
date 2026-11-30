import { useState } from 'react';
import { Lock, RefreshCw, Save } from 'lucide-react';
import type { Settings } from '@honeypot/shared';
import { Card, CardHeader } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Field, Input, Select, Toggle } from '@/components/ui/Input';
import { ProgressBar } from '@/components/ui/Progress';
import { InlineSpinner } from '@/components/ui/Feedback';
import { PageHeader } from '@/components/shared';
import { useSettings, useSettingsMutation } from '@/api/hooks';
import { useToast } from '@/lib/toast';
import { clampPercent } from '@/lib/num';

export default function SettingsPage() {
  const { data, isLoading } = useSettings();
  const { mutate } = useSettingsMutation();
  const { toast } = useToast();

  if (isLoading || !data) {
    return (
      <>
        <PageHeader title="Settings" subtitle="Retention, sanitization and stream configuration" />
        <Card>
          <InlineSpinner label="Loading settings…" />
        </Card>
      </>
    );
  }

  const usedPct = clampPercent((data.retentionUsedGb / Math.max(1, data.retentionTotalGb)) * 100);

  return (
    <>
      <PageHeader title="Settings" subtitle="Retention, sanitization and stream configuration" />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Data retention */}
        <Card>
          <CardHeader title="Data retention" subtitle="Captured telemetry is purged after this window" />
          <div className="space-y-4 px-5 pb-5">
            <div className="rounded-xl border border-line p-4">
              <div className="flex items-center justify-between text-[13px]">
                <span className="text-ink-muted">Storage used</span>
                <span className="font-medium tabular-nums text-ink">
                  {data.retentionUsedGb.toFixed(1)} GB of {data.retentionTotalGb} GB
                </span>
              </div>
              <ProgressBar value={usedPct} tone={usedPct > 85 ? 'danger' : 'accent'} className="mt-2.5" />
              <p className="mt-2 text-xs text-ink-faint">
                Oldest events are dropped automatically when the window or the storage cap is reached.
              </p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Retention window">
                <Select
                  value={String(data.retentionDays)}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    mutate({ retentionDays: v } as unknown as Record<string, unknown>, { onSuccess: () => toast(`Retention window set to ${v} days.`) });
                  }}
                >
                  {[7, 14, 30, 60, 90].map((d) => (
                    <option key={d} value={d}>{d} days</option>
                  ))}
                </Select>
              </Field>
              <Field label="Storage cap (GB)">
                <Input
                  type="number"
                  min={5}
                  max={500}
                  defaultValue={data.retentionTotalGb}
                  onBlur={(e) => {
                    const v = Number(e.target.value);
                    if (v >= 5 && v !== data.retentionTotalGb) {
                      mutate({ retentionTotalGb: v }, { onSuccess: () => toast(`Storage cap set to ${v} GB.`) });
                    }
                  }}
                />
              </Field>
            </div>
          </div>
        </Card>

        {/* Privacy & sanitization */}
        <Card>
          <CardHeader title="Privacy & sanitization" subtitle="Applied at ingest, before storage" />
          <div className="space-y-1 px-5 pb-5">
            <SettingToggle
              title="Redact passwords and secrets"
              hint="Enforced by sensor firmware at ingest; cannot be disabled while any sensor is in observe mode."
              checked={data.redactPasswords}
              disabled
              onChange={() => undefined}
            />
            <SettingToggle
              title="Sanitize user agents"
              hint="Strip client version strings from stored HTTP evidence."
              checked={data.sanitizeUserAgents}
              onChange={(v) => mutate({ sanitizeUserAgents: v }, { onSuccess: () => toast(`User-agent sanitization ${v ? 'enabled' : 'disabled'}.`) })}
            />
            <SettingToggle
              title="Hash source IPs in exports"
              hint="Replace source IPs with keyed hashes in CSV/STIX exports."
              checked={data.hashIpsInExports}
              onChange={(v) => mutate({ hashIpsInExports: v }, { onSuccess: () => toast(`IP hashing in exports ${v ? 'enabled' : 'disabled'}.`) })}
            />
            <div className="mt-3 flex items-start gap-2.5 rounded-lg bg-success-soft px-3.5 py-3">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-success" />
              <p className="text-[12.5px] leading-5 text-ink">
                All captured commands, files and payloads are treated as untrusted: they are stored as inert,
                escaped evidence and never executed by any platform component.
              </p>
            </div>
          </div>
        </Card>

        {/* Live stream */}
        <Card>
          <CardHeader title="Live stream" subtitle="Real-time WebSocket telemetry" />
          <div className="space-y-4 px-5 pb-5">
            <SettingToggle
              title="Enable live stream"
              hint="When off, the dashboard shows historical data only."
              checked={data.liveStreamEnabled}
              onChange={(v) => mutate({ liveStreamEnabled: v }, { onSuccess: () => toast(`Live stream ${v ? 'enabled' : 'disabled'}.`) })}
            />
            <div className="grid grid-cols-2 gap-3">
              <Field label="Min interval (ms)" hint="Faster events during bursts">
                <Input
                  type="number"
                  min={200}
                  max={10_000}
                  defaultValue={data.streamMinIntervalMs}
                  onBlur={(e) => {
                    const v = Number(e.target.value);
                    if (v >= 200 && v !== data.streamMinIntervalMs) mutate({ streamMinIntervalMs: v }, { onSuccess: () => toast('Stream pacing updated.') });
                  }}
                />
              </Field>
              <Field label="Max interval (ms)" hint="Quiet period pacing">
                <Input
                  type="number"
                  min={500}
                  max={60_000}
                  defaultValue={data.streamMaxIntervalMs}
                  onBlur={(e) => {
                    const v = Number(e.target.value);
                    if (v >= 500 && v !== data.streamMaxIntervalMs) mutate({ streamMaxIntervalMs: v }, { onSuccess: () => toast('Stream pacing updated.') });
                  }}
                />
              </Field>
            </div>
          </div>
        </Card>

        {/* API access */}
        <Card>
          <CardHeader title="API access" subtitle="Token used by sensors and automation" />
          <div className="space-y-4 px-5 pb-5">
            <div className="flex items-center justify-between rounded-xl border border-line bg-[#FAFBFC] px-4 py-3">
              <div>
                <p className="text-[13px] font-medium text-ink">Manager API token</p>
                <p className="mono mt-1 text-[12.5px] text-ink-muted">hgat_••••••••••••{data.apiTokenLast4}</p>
              </div>
              <Button
                icon={<RefreshCw className="h-4 w-4" />}
                onClick={() => toast('Token rotation requires confirmation from two administrators in production.')}
              >
                Regenerate
              </Button>
            </div>
            <p className="text-xs leading-4 text-ink-faint">
              The token grants read access to sanitized telemetry and write access to configuration. Scope it per sensor
              in production via RBAC.
            </p>
            <div className="flex justify-end">
              <Button
                variant="primary"
                icon={<Save className="h-4 w-4" />}
                onClick={() => toast('All changes are saved immediately on toggle.')}
              >
                Done
              </Button>
            </div>
          </div>
        </Card>
      </div>
    </>
  );
}

function SettingToggle({
  title,
  hint,
  checked,
  onChange,
  disabled,
}: {
  title: string;
  hint: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-line-subtle py-3.5 last:border-0">
      <div>
        <p className="text-[13.5px] font-medium text-ink">{title}</p>
        <p className="mt-0.5 text-xs leading-4 text-ink-muted">{hint}</p>
      </div>
      <Toggle checked={checked} onChange={onChange} disabled={disabled} label={title} />
    </div>
  );
}

export type { Settings };
