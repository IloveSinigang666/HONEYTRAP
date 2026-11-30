/** Aggregation queries over the telemetry store. */

import type {
  AnalyticsPayload, GeoBucket, Kpis, KpiDelta, OverviewPayload, ProtocolSlice,
  RangeKey, RecentSessionRow, SensorHealth, Severity, SecurityEvent, Session,
  TechniqueObservation, TimeseriesPoint,
} from '@honeypot/shared';
import { SEVERITIES, SEVERITY_RANK } from '@honeypot/shared';
import { ATTACK_TECHNIQUE_BY_ID } from './data/attack';
import { Store } from './store';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export const RANGE_MS: Record<RangeKey, number> = {
  '24h': DAY,
  '7d': 7 * DAY,
  '30d': 30 * DAY,
};

export function rangeWindow(range: RangeKey, nowMs: number): { fromMs: number; toMs: number } {
  return { fromMs: nowMs - RANGE_MS[range], toMs: nowMs };
}

function ts(iso: string): number {
  return new Date(iso).getTime();
}

const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function pad(n: number): string {
  return n.toString().padStart(2, '0');
}

function dailyLabel(d: Date): string {
  return `${MONTH_NAMES[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

function bucketSize(range: RangeKey): number {
  if (range === '24h') return HOUR;
  if (range === '7d') return 6 * HOUR;
  return DAY;
}

function bucketLabel(range: RangeKey, bucketStart: Date): string {
  if (range === '24h') return `${pad(bucketStart.getUTCHours())}:00`;
  if (range === '7d') return `${bucketStart.getUTCDate()}/${bucketStart.getUTCMonth() + 1} ${pad(bucketStart.getUTCHours())}:00`;
  return dailyLabel(bucketStart);
}

export function eventsInRange(store: Store, fromMs: number, toMs: number): SecurityEvent[] {
  const out: SecurityEvent[] = [];
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t >= fromMs && t <= toMs) out.push(ev);
  }
  return out;
}

export function sessionsInRange(store: Store, fromMs: number, toMs: number): Session[] {
  const out: Session[] = [];
  for (const s of store.sessions) {
    const t = ts(s.startedAt);
    if (t >= fromMs && t <= toMs) out.push(s);
  }
  return out;
}

export function timeseries(
  store: Store, fromMs: number, toMs: number, range: RangeKey,
): TimeseriesPoint[] {
  const size = bucketSize(range);
  const buckets: TimeseriesPoint[] = [];
  const ipsPerBucket: Set<string>[] = [];
  for (let t = Math.floor(fromMs / size) * size; t <= toMs; t += size) {
    buckets.push({
      timestamp: new Date(t).toISOString(),
      label: bucketLabel(range, new Date(t)),
      interactions: 0,
      uniqueSources: 0,
    });
    ipsPerBucket.push(new Set());
  }
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t < fromMs || t > toMs) continue;
    const idx = Math.floor((Math.floor(t / size) * size - Math.floor(fromMs / size) * size) / size);
    const b = buckets[idx];
    if (!b) continue;
    b.interactions++;
    ipsPerBucket[idx].add(ev.sourceIp);
  }
  buckets.forEach((b, i) => { b.uniqueSources = ipsPerBucket[i].size; });
  return buckets;
}

export function protocolSlices(store: Store, fromMs: number, toMs: number): ProtocolSlice[] {
  const slices: ProtocolSlice[] = [
    { protocol: 'ssh', count: 0, uniqueSources: 0 },
    { protocol: 'http', count: 0, uniqueSources: 0 },
    { protocol: 'ftp', count: 0, uniqueSources: 0 },
    { protocol: 'mysql', count: 0, uniqueSources: 0 },
  ];
  const ips: Record<string, Set<string>> = { ssh: new Set(), http: new Set(), ftp: new Set(), mysql: new Set() };
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t < fromMs || t > toMs) continue;
    const slice = slices.find((s) => s.protocol === ev.protocol);
    if (!slice) continue;
    slice.count++;
    ips[ev.protocol].add(ev.sourceIp);
  }
  slices.forEach((s) => { s.uniqueSources = ips[s.protocol].size; });
  return slices;
}

export function geoBuckets(store: Store, fromMs: number, toMs: number, limit: number): GeoBucket[] {
  const counts = new Map<string, { count: number }>();
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t < fromMs || t > toMs) continue;
    const intel = store.sources.get(ev.sourceIp);
    if (!intel) continue;
    const cur = counts.get(intel.geo.countryCode);
    if (cur) cur.count++;
    else counts.set(intel.geo.countryCode, { count: 1 });
  }
  const byCountry = new Map<string, GeoBucket>();
  counts.forEach((v, cc) => {
    const sample = store.sources.get(Array.from(store.sources.values()).find((s) => s.geo.countryCode === cc)?.ip ?? '');
    if (!sample) return;
    byCountry.set(cc, {
      countryCode: cc,
      country: sample.geo.country,
      city: sample.geo.city,
      latitude: sample.geo.latitude,
      longitude: sample.geo.longitude,
      count: v.count,
    });
  });
  return Array.from(byCountry.values()).sort((a, b) => b.count - a.count).slice(0, limit);
}

export function techniqueObservations(
  store: Store, fromMs: number, toMs: number, limit?: number,
): TechniqueObservation[] {
  const counts = new Map<string, { count: number; last: string }>();
  const sessionsByTech = new Map<string, Map<string, number>>();
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t < fromMs || t > toMs) continue;
    for (const tid of ev.techniqueIds) {
      const cur = counts.get(tid);
      if (cur) { cur.count++; if (ev.timestamp > cur.last) cur.last = ev.timestamp; }
      else counts.set(tid, { count: 1, last: ev.timestamp });
      let per = sessionsByTech.get(tid);
      if (!per) { per = new Map(); sessionsByTech.set(tid, per); }
      per.set(ev.sessionId, (per.get(ev.sessionId) ?? 0) + 1);
    }
  }
  const out: TechniqueObservation[] = [];
  counts.forEach((v, tid) => {
    const tech = ATTACK_TECHNIQUE_BY_ID[tid];
    const per = sessionsByTech.get(tid);
    let confSum = 0;
    let confN = 0;
    per?.forEach((_, sessionId) => {
      const s = store.sessions.find((x) => x.id === sessionId);
      if (s) { confSum += s.classificationConfidence * 100; confN++; }
    });
    out.push({
      techniqueId: tid,
      name: tech?.name ?? tid,
      tacticIds: tech?.tacticIds ?? [],
      count: v.count,
      confidence: confN ? Math.round(confSum / confN) : 60,
      sessionCount: per?.size ?? 0,
      lastObserved: v.last,
    });
  });
  out.sort((a, b) => b.count - a.count);
  return limit ? out.slice(0, limit) : out;
}

function delta(cur: number, prev: number): KpiDelta {
  if (prev === 0) return { direction: cur === 0 ? 'flat' : 'up', value: cur === 0 ? 0 : 100 };
  const pct = Math.round(((cur - prev) / prev) * 1000) / 10;
  return { direction: Math.abs(pct) < 1 ? 'flat' : pct > 0 ? 'up' : 'down', value: Math.abs(pct) };
}

export function uniqueIps(store: Store, fromMs: number, toMs: number): number {
  const set = new Set<string>();
  for (const ev of store.events) {
    const t = ts(ev.timestamp);
    if (t >= fromMs && t <= toMs) set.add(ev.sourceIp);
  }
  return set.size;
}

export function computeKpis(store: Store, range: RangeKey, nowMs: number): Kpis {
  const { fromMs, toMs } = rangeWindow(range, nowMs);
  const prev = { fromMs: fromMs - RANGE_MS[range], toMs: fromMs };
  const span = RANGE_MS[range];

  const onlineSensors = store.sensors.filter((s) => s.status === 'online' && s.profile.enabled).length;
  const onlinePrev = onlineSensors; // sensors rarely change; keep flat
  const eventsCur = eventsInRange(store, fromMs, toMs).length;
  const eventsPrev = eventsInRange(store, prev.fromMs, prev.toMs).length;
  const uniqCur = uniqueIps(store, fromMs, toMs);
  const uniqPrev = uniqueIps(store, prev.fromMs, prev.toMs);
  const activeCur = store.sessions.filter((s) => s.status === 'active').length;
  const indicatorsNew = store.indicators.filter((i) => ts(i.firstSeen) >= nowMs - span).length;
  const indicatorsPrev = store.indicators.filter((i) => ts(i.firstSeen) >= nowMs - 2 * span && ts(i.firstSeen) < nowMs - span).length;
  const techCur = new Set(eventsInRange(store, fromMs, toMs).flatMap((e) => e.techniqueIds)).size;
  const techPrev = new Set(eventsInRange(store, prev.fromMs, prev.toMs).flatMap((e) => e.techniqueIds)).size;

  return {
    activeSensors: { value: onlineSensors, delta: delta(onlineSensors, onlinePrev) },
    totalInteractions: { value: eventsCur, delta: delta(eventsCur, eventsPrev) },
    uniqueSources: { value: uniqCur, delta: delta(uniqCur, uniqPrev) },
    activeSessions: { value: activeCur, delta: { direction: 'flat', value: 0 } },
    indicators: { value: store.indicators.filter((i) => i.status === 'active').length, delta: delta(indicatorsNew, indicatorsPrev) },
    techniquesObserved: { value: techCur, delta: delta(techCur, techPrev) },
  };
}

export function sensorHealth(store: Store): SensorHealth[] {
  return store.sensors.map((s) => ({
    sensorId: s.id,
    name: s.name,
    protocol: s.protocol,
    status: s.status,
    uptimePct: s.uptimePct,
    events24h: s.events24h,
    lastHeartbeat: s.lastHeartbeat,
    segment: s.segment,
  }));
}

export function buildOverview(store: Store, range: RangeKey, nowMs: number): OverviewPayload {
  const { fromMs, toMs } = rangeWindow(range, nowMs);
  const recent = store.sessions.slice(-10).reverse();
  const recentRows: RecentSessionRow[] = recent.map((s) => ({
    id: s.id,
    timestamp: s.startedAt,
    sourceIp: s.sourceIp,
    countryCode: store.sources.get(s.sourceIp)?.geo.countryCode ?? '--',
    protocol: s.protocol,
    sensorId: s.sensorId,
    classification: s.classification,
    severity: s.severity,
    investigationStatus: s.investigationStatus,
    riskScore: s.riskScore,
  }));
  return {
    range,
    kpis: computeKpis(store, range, nowMs),
    activityTrend: timeseries(store, fromMs, toMs, range),
    protocolDistribution: protocolSlices(store, fromMs, toMs),
    geoDistribution: geoBuckets(store, fromMs, toMs, 60),
    recentSessions: recentRows,
    sensorHealth: sensorHealth(store),
    topTechniques: techniqueObservations(store, fromMs, toMs, 8),
    generatedAt: new Date(nowMs).toISOString(),
  };
}

const DURATION_BUCKETS: [string, number][] = [
  ['<10s', 10_000], ['10s–1m', MINUTE], ['1–5m', 5 * MINUTE], ['5–15m', 15 * MINUTE], ['15–60m', HOUR], ['>1h', Infinity],
];

export function buildAnalytics(store: Store, range: RangeKey, nowMs: number): AnalyticsPayload {
  const { fromMs, toMs } = rangeWindow(range, nowMs);
  const sessions = sessionsInRange(store, fromMs, toMs);
  const events = eventsInRange(store, fromMs, toMs);
  const size = range === '24h' ? HOUR : DAY;
  const nBuckets = Math.max(1, Math.ceil((toMs - fromMs) / size));

  const sessionsByProtocol: AnalyticsPayload['sessionsByProtocol'] = [];
  const severityMix: AnalyticsPayload['severityMix'] = [];
  for (let i = 0; i < nBuckets; i++) {
    const t = Math.floor(fromMs / size) * size + i * size;
    const d = new Date(t);
    const label = range === '24h' ? `${pad(d.getUTCHours())}:00` : dailyLabel(d);
    sessionsByProtocol.push({ timestamp: new Date(t).toISOString(), label, ssh: 0, http: 0, ftp: 0, mysql: 0 });
    severityMix.push({ timestamp: new Date(t).toISOString(), label, critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  }
  for (const s of sessions) {
    const t = ts(s.startedAt);
    const idx = Math.floor((Math.floor(t / size) * size - Math.floor(fromMs / size) * size) / size);
    const sb = sessionsByProtocol[idx];
    if (sb) sb[s.protocol]++;
    const sm = severityMix[idx];
    if (sm) sm[s.severity]++;
  }

  const heatmap = new Map<string, number>();
  for (const ev of events) {
    const d = new Date(ev.timestamp);
    const key = `${d.getUTCDay()}:${d.getUTCHours()}`;
    heatmap.set(key, (heatmap.get(key) ?? 0) + 1);
  }
  const hourlyHeatmap: AnalyticsPayload['hourlyHeatmap'] = [];
  for (let day = 0; day < 7; day++) {
    for (let hour = 0; hour < 24; hour++) {
      hourlyHeatmap.push({ day, hour, count: heatmap.get(`${day}:${hour}`) ?? 0 });
    }
  }

  const typeCounts = new Map<string, { count: number; severity: Severity }>();
  for (const ev of events) {
    const cur = typeCounts.get(ev.type);
    if (cur) {
      cur.count++;
      if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[cur.severity]) cur.severity = ev.severity;
    } else typeCounts.set(ev.type, { count: 1, severity: ev.severity });
  }
  const eventTypes = Array.from(typeCounts.entries())
    .map(([type, v]) => ({
      type,
      label: type.split('.').map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join(' · '),
      count: v.count,
      severity: v.severity,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  const perIp = new Map<string, number>();
  for (const s of sessions) perIp.set(s.sourceIp, (perIp.get(s.sourceIp) ?? 0) + 1);
  const topSources = Array.from(perIp.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 15)
    .map(([ip, count]) => {
      const intel = store.sources.get(ip);
      return intel ? { ...intel, totalSessions: count } : undefined;
    })
    .filter((x): x is NonNullable<typeof x> => Boolean(x));

  const durationBuckets = DURATION_BUCKETS.map(([label]) => ({ label, count: 0 }));
  for (const s of sessions) {
    for (let i = 0; i < DURATION_BUCKETS.length; i++) {
      if (s.durationMs < DURATION_BUCKETS[i][1]) { durationBuckets[i].count++; break; }
    }
  }

  return {
    range,
    sessionsByProtocol,
    severityMix,
    hourlyHeatmap,
    topCountries: geoBuckets(store, fromMs, toMs, 8).map((g) => ({ country: g.country, countryCode: g.countryCode, count: g.count })),
    eventTypes,
    durationBuckets,
    topSources,
  };
}
