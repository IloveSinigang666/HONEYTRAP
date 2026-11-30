/** Domain metadata: protocol/severity/status presentation tokens. */

import type { LucideIcon } from 'lucide-react';
import {
  Database, FolderSync, Globe, SquareTerminal,
} from 'lucide-react';
import type {
  IndicatorType, InvestigationStatus, Protocol, SensorStatus, Severity,
} from '@honeypot/shared';

export type Tone = 'accent' | 'success' | 'warning' | 'danger' | 'neutral' | 'info';

export const PROTOCOL_META: Record<Protocol, { label: string; icon: LucideIcon }> = {
  ssh: { label: 'SSH', icon: SquareTerminal },
  http: { label: 'HTTP', icon: Globe },
  ftp: { label: 'FTP', icon: FolderSync },
  mysql: { label: 'MySQL', icon: Database },
};

export const PROTOCOL_ORDER: Protocol[] = ['ssh', 'http', 'ftp', 'mysql'];

export const SEVERITY_META: Record<Severity, { label: string; tone: Tone; rank: number }> = {
  critical: { label: 'Critical', tone: 'danger', rank: 4 },
  high: { label: 'High', tone: 'danger', rank: 3 },
  medium: { label: 'Medium', tone: 'warning', rank: 2 },
  low: { label: 'Low', tone: 'neutral', rank: 1 },
  info: { label: 'Info', tone: 'info', rank: 0 },
};

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITIES = SEVERITY_ORDER;

export const INVESTIGATION_META: Record<InvestigationStatus, { label: string; tone: Tone }> = {
  new: { label: 'New', tone: 'accent' },
  triage: { label: 'Triage', tone: 'warning' },
  investigating: { label: 'Investigating', tone: 'info' },
  resolved: { label: 'Resolved', tone: 'success' },
  ignored: { label: 'Ignored', tone: 'neutral' },
};

export const SENSOR_STATUS_META: Record<SensorStatus, { label: string; tone: Tone; dot: string }> = {
  online: { label: 'Online', tone: 'success', dot: 'bg-success' },
  degraded: { label: 'Degraded', tone: 'warning', dot: 'bg-warning' },
  offline: { label: 'Offline', tone: 'danger', dot: 'bg-danger' },
};

export const INDICATOR_TYPE_META: Record<IndicatorType, { label: string }> = {
  ip: { label: 'IP address' },
  domain: { label: 'Domain' },
  url: { label: 'URL' },
  'user-agent': { label: 'User agent' },
  'file-hash': { label: 'File hash' },
};

export const INDICATOR_TYPE_ORDER: IndicatorType[] = ['ip', 'domain', 'url', 'user-agent', 'file-hash'];
export const INDICATOR_TYPES = INDICATOR_TYPE_ORDER;

export const PAGE_TITLES: Record<string, { title: string; subtitle: string }> = {
  '/': { title: 'Overview', subtitle: 'Fleet-wide activity across all honeypot sensors' },
  '/honeypots': { title: 'Honeypots', subtitle: 'Sensor inventory, health and simulated service profiles' },
  '/live': { title: 'Live Activity', subtitle: 'Real-time interaction stream from all sensors' },
  '/sessions': { title: 'Sessions', subtitle: 'Investigate interaction timelines and source intelligence' },
  '/threat-intel': { title: 'Threat Intelligence', subtitle: 'Source reputation, ASN metadata and attribution' },
  '/attack': { title: 'MITRE ATT&CK', subtitle: 'Observed behavior mapped to tactics and techniques' },
  '/indicators': { title: 'Indicators', subtitle: 'IOC management with confidence scoring and export' },
  '/analytics': { title: 'Analytics', subtitle: 'Trend analysis across protocols, sources and severity' },
  '/reports': { title: 'Reports', subtitle: 'Generated daily and weekly activity summaries' },
  '/admin/integrations': { title: 'Integrations', subtitle: 'Connected enrichment and notification services' },
  '/admin/audit': { title: 'Audit Logs', subtitle: 'Workspace configuration and analyst actions' },
  '/admin/settings': { title: 'Settings', subtitle: 'Retention, sanitization and stream configuration' },
};
