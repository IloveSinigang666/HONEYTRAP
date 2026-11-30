import { ExternalLink, Info, KeyRound, Puzzle, Webhook } from 'lucide-react';
import type { Integration } from '@honeypot/shared';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Toggle } from '@/components/ui/Input';
import { InlineSpinner } from '@/components/ui/Feedback';
import { PageHeader } from '@/components/shared';
import { useIntegrationMutation, useIntegrations } from '@/api/hooks';
import { timeAgo } from '@/lib/format';
import { useToast } from '@/lib/toast';

const CATEGORY_ICONS: Record<string, typeof Puzzle> = {
  'IP reputation': Webhook,
  Geolocation: Puzzle,
  'File & URL analysis': Puzzle,
  'Threat intelligence platform': Puzzle,
  Notifications: Puzzle,
  Alerting: Puzzle,
};

export default function IntegrationsPage() {
  const { data, isLoading } = useIntegrations();
  const { mutate } = useIntegrationMutation();
  const { toast } = useToast();

  return (
    <>
      <PageHeader
        title="Integrations"
        subtitle="Connected enrichment and notification services"
      />

      <div className="mb-4 flex items-start gap-3 rounded-xl border border-line bg-accent-soft px-4 py-3">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent-600" />
        <p className="text-[13px] leading-5 text-accent-800">
          In this prototype, API credentials are stored as masked references only. In production, secrets live in the
          platform vault and are never exposed to the dashboard.
        </p>
      </div>

      {isLoading ? (
        <InlineSpinner label="Loading integrations…" />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {data?.map((integ) => (
            <IntegrationCard
              key={integ.key}
              integration={integ}
              onToggle={(connect) =>
                mutate(
                  { key: integ.key, status: connect ? 'connected' : 'disconnected' },
                  { onSuccess: () => toast(`${integ.name} ${connect ? 'connected' : 'disconnected'}.`) },
                )
              }
            />
          ))}
        </div>
      )}
    </>
  );
}

function IntegrationCard({ integration, onToggle }: { integration: Integration; onToggle: (connect: boolean) => void }) {
  const Icon = CATEGORY_ICONS[integration.category] ?? Puzzle;
  const connected = integration.status === 'connected';
  return (
    <Card className="flex flex-col">
      <div className="flex items-start justify-between px-5 pb-3 pt-5">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent-soft text-accent-600">
            <Icon className="h-5 w-5" strokeWidth={1.8} />
          </span>
          <div>
            <h3 className="text-[15px] font-semibold text-ink">{integration.name}</h3>
            <p className="text-xs text-ink-faint">{integration.category}</p>
          </div>
        </div>
        <Toggle checked={connected} onChange={onToggle} label={`${integration.name} connected`} />
      </div>
      <p className="px-5 pb-4 text-[13px] leading-5 text-ink-muted">{integration.description}</p>
      <div className="mt-auto border-t border-line-subtle px-5 py-3.5">
        <div className="flex items-center justify-between">
          {connected ? (
            <span className="flex items-center gap-2 text-xs text-ink-muted">
              <KeyRound className="h-3.5 w-3.5 text-ink-faint" />
              <span className="mono">••••{integration.keyLast4}</span>
              {integration.lastSync && <span className="text-ink-faint">· synced {timeAgo(integration.lastSync)}</span>}
            </span>
          ) : (
            <Badge tone="neutral">Not connected</Badge>
          )}
          <a
            href={integration.docsUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-xs font-medium text-accent-600 hover:text-accent-700"
          >
            Docs
            <ExternalLink className="h-3 w-3" />
          </a>
        </div>
      </div>
    </Card>
  );
}
