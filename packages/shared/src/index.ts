/**
 * @honeypot/shared — domain types shared by the mock server and the dashboard.
 * This is the single source of truth for the API contract.
 */

export type Protocol = 'ssh' | 'http' | 'ftp' | 'mysql';
export const PROTOCOLS: Protocol[] = ['ssh', 'http', 'ftp', 'mysql'];
export const PROTOCOL_LABELS: Record<Protocol, string> = {
  ssh: 'SSH',
  http: 'HTTP',
  ftp: 'FTP',
  mysql: 'MySQL',
};

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type InvestigationStatus = 'new' | 'triage' | 'investigating' | 'resolved' | 'ignored';

export type SensorStatus = 'online' | 'degraded' | 'offline';

export type IndicatorType = 'ip' | 'domain' | 'url' | 'user-agent' | 'file-hash';
export const INDICATOR_TYPES: IndicatorType[] = ['ip', 'domain', 'url', 'user-agent', 'file-hash'];

export type IndicatorStatus = 'active' | 'retired' | 'false-positive';

/* ------------------------------------------------------------------ */
/* Sensors                                                             */
/* ------------------------------------------------------------------ */

export interface ServiceProfile {
  banner: string;
  osFingerprint: string;
  maxSessions: number;
  promptDelayMs: number;
  decoyCredentials: string[];
  enabled: boolean;
}

export interface Sensor {
  id: string;
  name: string;
  protocol: Protocol;
  segment: string;
  status: SensorStatus;
  bindAddress: string;
  version: string;
  uptimeSeconds: number;
  uptimePct: number;
  lastHeartbeat: string;
  events24h: number;
  profile: ServiceProfile;
  createdAt: string;
}

/* ------------------------------------------------------------------ */
/* Geo & source intelligence                                           */
/* ------------------------------------------------------------------ */

export interface GeoInfo {
  country: string;
  countryCode: string;
  city: string;
  latitude: number;
  longitude: number;
  asn: string;
  isp: string;
}

export interface SourceReputation {
  score: number; // 0-100, higher = more likely malicious
  listings: string[];
  firstSeen: string;
  lastSeen: string;
}

export interface SourceIntel {
  ip: string;
  geo: GeoInfo;
  reputation: SourceReputation;
  totalSessions: number;
  criticalSessions: number;
  protocols: Protocol[];
  topClassification: string;
  lastEventAt: string;
}

/* ------------------------------------------------------------------ */
/* Events & sessions                                                   */
/* ------------------------------------------------------------------ */

export interface SanitizedDetail {
  fields: Record<string, string>;
  redactedCount: number;
}

export interface SecurityEvent {
  id: string;
  sessionId: string;
  sensorId: string;
  protocol: Protocol;
  timestamp: string;
  sourceIp: string;
  type: string;
  summary: string;
  severity: Severity;
  detail: SanitizedDetail;
  techniqueIds: string[];
}

export interface AnalystNote {
  id: string;
  author: string;
  createdAt: string;
  body: string;
}

export interface Session {
  id: string;
  sensorId: string;
  protocol: Protocol;
  sourceIp: string;
  startedAt: string;
  endedAt: string | null;
  durationMs: number;
  eventCount: number;
  severity: Severity;
  status: 'active' | 'closed';
  classification: string;
  classificationConfidence: number;
  techniqueIds: string[];
  investigationStatus: InvestigationStatus;
  riskScore: number;
  analystNotes: AnalystNote[];
}

export interface SessionDetail {
  session: Session;
  events: SecurityEvent[];
  source: SourceIntel;
  relatedIndicators: Indicator[];
}

/* ------------------------------------------------------------------ */
/* Threat intelligence                                                 */
/* ------------------------------------------------------------------ */

export interface Indicator {
  id: string;
  type: IndicatorType;
  value: string;
  confidence: number;
  severity: Severity;
  sources: string[];
  firstSeen: string;
  lastSeen: string;
  occurrenceCount: number;
  relatedTechniqueIds: string[];
  tags: string[];
  status: IndicatorStatus;
}

/* ------------------------------------------------------------------ */
/* MITRE ATT&CK                                                        */
/* ------------------------------------------------------------------ */

export interface AttackTactic {
  id: string;
  name: string;
  url: string;
}

export interface AttackTechnique {
  id: string;
  name: string;
  tacticIds: string[];
  description: string;
  platforms: string[];
  detectionHint: string;
  isSubTechnique: boolean;
  parentId?: string;
}

export interface TechniqueObservation {
  techniqueId: string;
  name: string;
  tacticIds: string[];
  count: number;
  confidence: number;
  sessionCount: number;
  lastObserved: string;
}

export interface AttackMatrixPayload {
  tactics: AttackTactic[];
  techniques: AttackTechnique[];
  observations: Record<string, TechniqueObservation>;
  observedCount: number;
  totalTechniques: number;
}

/* ------------------------------------------------------------------ */
/* Aggregates                                                          */
/* ------------------------------------------------------------------ */

export type RangeKey = '24h' | '7d' | '30d';

export interface TimeseriesPoint {
  timestamp: string;
  label: string;
  interactions: number;
  uniqueSources: number;
}

export interface ProtocolSlice {
  protocol: Protocol;
  count: number;
  uniqueSources: number;
}

export interface GeoBucket {
  countryCode: string;
  country: string;
  city: string;
  latitude: number;
  longitude: number;
  count: number;
}

export interface SensorHealth {
  sensorId: string;
  name: string;
  protocol: Protocol;
  status: SensorStatus;
  uptimePct: number;
  events24h: number;
  lastHeartbeat: string;
  segment: string;
}

export interface KpiDelta {
  direction: 'up' | 'down' | 'flat';
  value: number;
}

export interface Kpis {
  activeSensors: { value: number; delta: KpiDelta };
  totalInteractions: { value: number; delta: KpiDelta };
  uniqueSources: { value: number; delta: KpiDelta };
  activeSessions: { value: number; delta: KpiDelta };
  indicators: { value: number; delta: KpiDelta };
  techniquesObserved: { value: number; delta: KpiDelta };
}

export interface RecentSessionRow {
  id: string;
  timestamp: string;
  sourceIp: string;
  countryCode: string;
  protocol: Protocol;
  sensorId: string;
  classification: string;
  severity: Severity;
  investigationStatus: InvestigationStatus;
  riskScore: number;
}

export interface OverviewPayload {
  range: RangeKey;
  kpis: Kpis;
  activityTrend: TimeseriesPoint[];
  protocolDistribution: ProtocolSlice[];
  geoDistribution: GeoBucket[];
  recentSessions: RecentSessionRow[];
  sensorHealth: SensorHealth[];
  topTechniques: TechniqueObservation[];
  generatedAt: string;
}

export interface AnalyticsPayload {
  range: RangeKey;
  sessionsByProtocol: { timestamp: string; label: string; ssh: number; http: number; ftp: number; mysql: number }[];
  severityMix: { timestamp: string; label: string; critical: number; high: number; medium: number; low: number; info: number }[];
  hourlyHeatmap: { day: number; hour: number; count: number }[];
  topCountries: { country: string; countryCode: string; count: number }[];
  eventTypes: { type: string; label: string; count: number; severity: Severity }[];
  durationBuckets: { label: string; count: number }[];
  topSources: SourceIntel[];
}

/* ------------------------------------------------------------------ */
/* Reports                                                             */
/* ------------------------------------------------------------------ */

export interface ReportBlockKpiRow {
  kind: 'kpi-row';
  items: { label: string; value: string; delta?: string; tone?: 'default' | 'positive' | 'negative' }[];
}
export interface ReportBlockParagraph {
  kind: 'paragraph';
  title: string;
  text: string;
}
export interface ReportBlockTable {
  kind: 'table';
  title: string;
  columns: string[];
  rows: string[][];
}
export interface ReportBlockList {
  kind: 'list';
  title: string;
  items: string[];
}

export type ReportBlock = ReportBlockKpiRow | ReportBlockParagraph | ReportBlockTable | ReportBlockList;

export interface Report {
  id: string;
  type: 'daily' | 'weekly';
  title: string;
  periodStart: string;
  periodEnd: string;
  generatedAt: string;
  blocks: ReportBlock[];
}

/* ------------------------------------------------------------------ */
/* Administration                                                      */
/* ------------------------------------------------------------------ */

export interface AuditLog {
  id: string;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
  outcome: 'success' | 'failure';
}

export interface Integration {
  key: string;
  name: string;
  category: string;
  description: string;
  status: 'connected' | 'disconnected' | 'error';
  keyLast4: string;
  lastSync: string;
  docsUrl: string;
}

export interface Settings {
  retentionDays: number;
  retentionUsedGb: number;
  retentionTotalGb: number;
  redactPasswords: boolean;
  sanitizeUserAgents: boolean;
  hashIpsInExports: boolean;
  liveStreamEnabled: boolean;
  streamMinIntervalMs: number;
  streamMaxIntervalMs: number;
  apiTokenLast4: string;
}

/* ------------------------------------------------------------------ */
/* Real-time stream & misc                                             */
/* ------------------------------------------------------------------ */

export interface StreamMessage {
  kind: 'hello' | 'event' | 'session-new' | 'session-close';
  at: string;
  event?: SecurityEvent;
  session?: Session;
  stats?: { sensorsOnline: number; eventsTotal: number; sessionsActive: number };
}

export interface NotificationItem {
  id: string;
  title: string;
  severity: Severity;
  at: string;
  sessionId: string;
  protocol: Protocol;
}

export interface SearchResults {
  sessions: { id: string; sourceIp: string; classification: string; severity: Severity; protocol: Protocol }[];
  indicators: { id: string; value: string; type: IndicatorType; severity: Severity }[];
  techniques: { id: string; name: string }[];
  sensors: { id: string; name: string; protocol: Protocol; status: SensorStatus }[];
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

export interface ListQuery {
  q?: string;
  page?: number;
  pageSize?: number;
  sort?: string;
  order?: 'asc' | 'desc';
  [key: string]: string | number | undefined;
}
