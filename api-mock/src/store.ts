/** In-memory telemetry store shared by REST routes and the live stream. */

import type {
  AuditLog, Indicator, Integration, Report, SecurityEvent, Sensor, Session, Settings, SourceIntel,
} from '@honeypot/shared';
import type { ActorCtx, RawEvent } from './generator/actors';

export interface Store {
  seed: number;
  sensors: Sensor[];
  sessions: Session[];
  events: SecurityEvent[];
  eventsBySession: Map<string, SecurityEvent[]>;
  /** Live sessions with events not yet "emitted" (streamed gradually). */
  pending: Map<string, { raw: RawEvent[]; ctx: ActorCtx }>;
  sources: Map<string, SourceIntel>;
  indicators: Indicator[];
  auditLogs: AuditLog[];
  reports: Report[];
  integrations: Integration[];
  settings: Settings;
  counters: { event: number; session: number };
  ipBook: import('./generator/history').IpBook;
}

export function logAudit(
  store: Store,
  actor: string,
  action: string,
  target: string,
  detail: string,
  outcome: 'success' | 'failure' = 'success',
): AuditLog {
  const entry: AuditLog = {
    id: `AUD-${Date.now().toString(36)}-${store.auditLogs.length + 1}`,
    at: new Date().toISOString(),
    actor,
    action,
    target,
    detail,
    outcome,
  };
  store.auditLogs.unshift(entry);
  return entry;
}

export const DEFAULT_SETTINGS: Settings = {
  retentionDays: 30,
  retentionUsedGb: 0,
  retentionTotalGb: 25,
  redactPasswords: true,
  sanitizeUserAgents: true,
  hashIpsInExports: false,
  liveStreamEnabled: true,
  streamMinIntervalMs: 900,
  streamMaxIntervalMs: 3200,
  apiTokenLast4: '7c2f',
};

export const DEFAULT_INTEGRATIONS: Integration[] = [
  {
    key: 'abuseipdb', name: 'AbuseIPDB', category: 'IP reputation',
    description: 'Confidence-of-abuse scoring and report counts for source addresses.',
    status: 'connected', keyLast4: '8f2a', lastSync: new Date(Date.now() - 11 * 60_000).toISOString(),
    docsUrl: 'https://www.abuseipdb.com/api',
  },
  {
    key: 'maxmind', name: 'MaxMind GeoIP2', category: 'Geolocation',
    description: 'Approximate geographic attribution and ASN/ISP metadata.',
    status: 'connected', keyLast4: 'b31d', lastSync: new Date(Date.now() - 3 * 3600_000).toISOString(),
    docsUrl: 'https://dev.maxmind.com/geoip/docs/web-services',
  },
  {
    key: 'virustotal', name: 'VirusTotal', category: 'File & URL analysis',
    description: 'Enrichment for captured file artifacts (hash lookups only, never submitted).',
    status: 'connected', keyLast4: 'e9c0', lastSync: new Date(Date.now() - 47 * 60_000).toISOString(),
    docsUrl: 'https://docs.virustotal.com',
  },
  {
    key: 'misp', name: 'MISP', category: 'Threat intelligence platform',
    description: 'Push and pull IOCs with your threat sharing community.',
    status: 'disconnected', keyLast4: '', lastSync: '',
    docsUrl: 'https://www.misp-project.org/documentation',
  },
  {
    key: 'slack', name: 'Slack', category: 'Notifications',
    description: 'Route high-severity detections to a SOC channel.',
    status: 'connected', keyLast4: '1a4b', lastSync: new Date(Date.now() - 2 * 60_000).toISOString(),
    docsUrl: 'https://api.slack.com/docs',
  },
  {
    key: 'pagerduty', name: 'PagerDuty', category: 'Alerting',
    description: 'Escalate critical findings to on-call rotations.',
    status: 'disconnected', keyLast4: '', lastSync: '',
    docsUrl: 'https://developer.pagerduty.com',
  },
];
