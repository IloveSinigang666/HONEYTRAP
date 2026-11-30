/**
 * Historical telemetry generation. Produces 30 days of deterministic, realistic
 * honeypot activity: sensors, sessions, sanitized events, source intel.
 */

import type {
  GeoInfo, Protocol, SecurityEvent, Sensor, Severity, Session, SourceIntel,
} from '@honeypot/shared';
import { SEVERITY_RANK } from '@honeypot/shared';
import { mulberry32, pick, randInt, chance, weightedPick, randFloat, hexId, Rng } from '../rng';
import { GEO_POOL, GeoEntry } from '../data/geo';
import { analystNames, indicatorTagByClassification, blacklistNames } from '../data/lexicon';
import { ACTORS, ActorCtx, ActorProfile, RawEvent } from './actors';
import { DEFAULT_INTEGRATIONS, DEFAULT_SETTINGS, Store } from '../store';
import { buildReport } from '../reporting';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/* ------------------------------------------------------------------ */
/* IP assignment — coherent "attacker returns" via per-actor caches    */
/* ------------------------------------------------------------------ */

export class IpBook {
  private byActor = new Map<string, string[]>();
  private geoByIp = new Map<string, GeoEntry>();

  assign(rng: Rng, actorKey: string): { ip: string; geo: GeoEntry } {
    const cached = this.byActor.get(actorKey);
    if (cached && cached.length > 0 && chance(rng, 0.62)) {
      const ip = pick(rng, cached);
      return { ip, geo: this.geoByIp.get(ip) as GeoEntry };
    }
    const geo = weightedPick(rng, GEO_POOL);
    const block = pick(rng, geo.blocks);
    const ip = `${block}${randInt(rng, 1, 254)}.${randInt(rng, 1, 254)}`;
    this.geoByIp.set(ip, geo);
    const list = this.byActor.get(actorKey) ?? [];
    if (list.length < 8) {
      list.push(ip);
      this.byActor.set(actorKey, list);
    }
    return { ip, geo };
  }

  geoFor(ip: string): GeoEntry | undefined {
    return this.geoByIp.get(ip);
  }
}

/* ------------------------------------------------------------------ */
/* Sensors                                                             */
/* ------------------------------------------------------------------ */

function buildSensors(nowMs: number): Sensor[] {
  const defs: {
    id: string; name: string; protocol: Protocol; segment: string; bind: string;
    banner: string; os: string; status: Sensor['status']; version: string; uptimePct: number;
    heartbeatMinAgo: number;
  }[] = [
    { id: 'hp-ssh-01', name: 'edge-ssh-01', protocol: 'ssh', segment: 'dmz-edge', bind: '10.0.40.11:22', banner: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6', os: 'Ubuntu 22.04 LTS', status: 'online', version: 'sensor 2.4.1', uptimePct: 99.94, heartbeatMinAgo: 1 },
    { id: 'hp-ssh-02', name: 'core-ssh-02', protocol: 'ssh', segment: 'core-lab', bind: '10.0.41.11:2222', banner: 'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2', os: 'Debian 12', status: 'online', version: 'sensor 2.4.1', uptimePct: 99.71, heartbeatMinAgo: 2 },
    { id: 'hp-http-01', name: 'edge-http-01', protocol: 'http', segment: 'dmz-edge', bind: '10.0.40.21:8080', banner: 'nginx/1.24.0 (Ubuntu)', os: 'Ubuntu 22.04 LTS', status: 'online', version: 'sensor 2.4.1', uptimePct: 99.88, heartbeatMinAgo: 1 },
    { id: 'hp-http-02', name: 'app-http-02', protocol: 'http', segment: 'core-lab', bind: '10.0.41.21:80', banner: 'Apache/2.4.57 (Debian)', os: 'Debian 12', status: 'online', version: 'sensor 2.3.9', uptimePct: 99.65, heartbeatMinAgo: 3 },
    { id: 'hp-ftp-01', name: 'edge-ftp-01', protocol: 'ftp', segment: 'dmz-edge', bind: '10.0.40.31:21', banner: 'vsftpd 3.0.5', os: 'Ubuntu 22.04 LTS', status: 'degraded', version: 'sensor 2.3.9', uptimePct: 97.18, heartbeatMinAgo: 7 },
    { id: 'hp-ftp-02', name: 'lab-ftp-02', protocol: 'ftp', segment: 'research-vlan', bind: '10.0.42.31:2121', banner: 'ProFTPD 1.3.8', os: 'Rocky Linux 9', status: 'online', version: 'sensor 2.4.1', uptimePct: 99.99, heartbeatMinAgo: 1 },
    { id: 'hp-mysql-01', name: 'core-mysql-01', protocol: 'mysql', segment: 'core-lab', bind: '10.0.41.41:3306', banner: 'MySQL 8.0.36', os: 'Ubuntu 22.04 LTS', status: 'online', version: 'sensor 2.4.1', uptimePct: 99.92, heartbeatMinAgo: 1 },
    { id: 'hp-mysql-02', name: 'lab-mysql-02', protocol: 'mysql', segment: 'research-vlan', bind: '10.0.42.41:3306', banner: 'MySQL 8.0.32', os: 'Rocky Linux 9', status: 'offline', version: 'sensor 2.3.6', uptimePct: 61.42, heartbeatMinAgo: 3 * 24 * 60 },
  ];

  return defs.map((d) => ({
    id: d.id,
    name: d.name,
    protocol: d.protocol,
    segment: d.segment,
    status: d.status,
    bindAddress: d.bind,
    version: d.version,
    uptimeSeconds: Math.round(d.uptimePct * 30 * DAY / 100),
    uptimePct: d.uptimePct,
    lastHeartbeat: new Date(nowMs - d.heartbeatMinAgo * 60_000).toISOString(),
    events24h: 0,
    profile: {
      banner: d.banner,
      osFingerprint: d.os,
      maxSessions: randInt(mulberry32(d.id.length * 977 + d.bind.length), 8, 64),
      promptDelayMs: randInt(mulberry32(d.id.length * 131), 150, 1200),
      decoyCredentials: d.protocol === 'ssh' ? ['admin', 'deploy', 'ubuntu'] : d.protocol === 'mysql' ? ['admin', 'wordpress'] : [],
      enabled: d.status !== 'offline',
    },
    createdAt: new Date(nowMs - 30 * DAY).toISOString(),
  }));
}

/* ------------------------------------------------------------------ */
/* Store assembly                                                      */
/* ------------------------------------------------------------------ */

export function ensureSource(
  store: Store,
  ip: string,
  geo: GeoEntry,
): SourceIntel {
  const existing = store.sources.get(ip);
  if (existing) return existing;
  const info: GeoInfo = {
    country: geo.country, countryCode: geo.cc, city: geo.city,
    latitude: geo.lat, longitude: geo.lon, asn: geo.asn, isp: geo.isp,
  };
  const intel: SourceIntel = {
    ip,
    geo: info,
    reputation: { score: 0, listings: [], firstSeen: '', lastSeen: '' },
    totalSessions: 0,
    criticalSessions: 0,
    protocols: [],
    topClassification: '',
    lastEventAt: '',
  };
  store.sources.set(ip, intel);
  return intel;
}

function classificationCounter(store: Store): Map<string, Map<string, number>> {
  const existing = (store as unknown as { _classCounts?: Map<string, Map<string, number>> })._classCounts;
  if (existing) return existing;
  const m = new Map<string, Map<string, number>>();
  (store as unknown as { _classCounts?: Map<string, Map<string, number>> })._classCounts = m;
  return m;
}

export function registerSession(store: Store, session: Session): void {
  store.sessions.push(session);
  const intel = store.sources.get(session.sourceIp);
  if (intel) {
    intel.totalSessions++;
    if (session.severity === 'high' || session.severity === 'critical') intel.criticalSessions++;
    if (!intel.protocols.includes(session.protocol)) intel.protocols.push(session.protocol);
  }
  const counts = classificationCounter(store);
  let per = counts.get(session.sourceIp);
  if (!per) { per = new Map(); counts.set(session.sourceIp, per); }
  per.set(session.classification, (per.get(session.classification) ?? 0) + 1);
}

export function emitEvent(store: Store, session: Session, raw: RawEvent, timestampMs: number): SecurityEvent {
  const sensor = store.sensors.find((s) => s.id === session.sensorId);
  const event: SecurityEvent = {
    id: `EVT-${(++store.counters.event).toString(16).padStart(7, '0')}`,
    sessionId: session.id,
    sensorId: session.sensorId,
    protocol: session.protocol,
    timestamp: new Date(timestampMs).toISOString(),
    sourceIp: session.sourceIp,
    type: raw.type,
    summary: raw.summary,
    severity: raw.severity,
    detail: { fields: raw.fields, redactedCount: raw.redactedCount ?? 0 },
    techniqueIds: raw.techniqueIds,
  };
  store.events.push(event);
  store.eventsBySession.get(session.id)?.push(event);
  session.eventCount++;
  const intel = store.sources.get(session.sourceIp);
  if (intel) {
    intel.lastEventAt = event.timestamp;
    if (!intel.reputation.firstSeen) intel.reputation.firstSeen = event.timestamp;
    intel.reputation.lastSeen = event.timestamp;
  }
  if (sensor && sensor.events24h !== undefined) sensor.events24h++;
  return event;
}

function actorCtx(rng: Rng, book: IpBook): ActorCtx {
  return {
    pickHost: () => weightedPick(rng, [
      { v: 'cdn-update-check.com', weight: 4 }, { v: 'metrics-collector.net', weight: 3 },
      { v: 'wp-plugins-cache.net', weight: 2 }, { v: 'ntp-sync-services.com', weight: 2 },
    ]).v,
    pickHostIp: () => book.assign(rng, '__hostip').ip,
    pickUserAgent: () => weightedPick(rng, [
      { v: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0', weight: 22 },
      { v: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0', weight: 10 },
      { v: 'python-requests/2.31.0', weight: 12 }, { v: 'python-urllib3/2.1.0', weight: 5 },
      { v: 'Go-http-client/1.1', weight: 6 }, { v: 'curl/8.4.0', weight: 7 },
      { v: 'Wget/1.21.4', weight: 5 }, { v: 'Masscan/1.3.2', weight: 3 },
      { v: 'ZGrab/0.1.0', weight: 4 }, { v: 'Nmap Scripting Engine', weight: 3 },
      { v: 'libwww-perl/6.67', weight: 2 },
    ]).v,
  };
}

export interface BuiltSession {
  session: Session;
  raw: RawEvent[];
  ctx: ActorCtx;
}

export function createSessionRecord(
  store: Store,
  rng: Rng,
  actor: ActorProfile,
  startMs: number,
): BuiltSession {
  const protocol = pick(rng, actor.protocols);
  const candidates = store.sensors.filter(
    (s) => s.protocol === protocol && s.status !== 'offline' && s.profile.enabled,
  );
  const sensor = candidates.length ? pick(rng, candidates) : store.sensors.find((s) => s.protocol === protocol) ?? store.sensors[0];
  const { ip, geo } = store.ipBook.assign(rng, actor.key);
  ensureSource(store, ip, geo);
  const ctx = actorCtx(rng, store.ipBook);
  const raw = actor.gen(rng, ctx);
  let severity: Severity = 'info';
  for (const ev of raw) if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[severity]) severity = ev.severity;
  const techniques = Array.from(new Set(raw.flatMap((e) => e.techniqueIds)));
  const maxOffset = raw.reduce((m, e) => Math.max(m, e.offsetMs), 0);
  const durationMs = Math.max(actor.durationRange[0], maxOffset + randInt(rng, 2_000, 30_000));
  const session: Session = {
    id: `SES-${(++store.counters.session).toString(16).toUpperCase().padStart(6, '0')}`,
    sensorId: sensor.id,
    protocol,
    sourceIp: ip,
    startedAt: new Date(startMs).toISOString(),
    endedAt: new Date(startMs + durationMs).toISOString(),
    durationMs,
    eventCount: 0,
    severity,
    status: 'closed',
    classification: actor.label,
    classificationConfidence: randFloat(rng, actor.confidenceRange[0], actor.confidenceRange[1]),
    techniqueIds: techniques,
    investigationStatus: pick(rng, [
      { v: 'new' as const, weight: 46 }, { v: 'triage' as const, weight: 20 },
      { v: 'investigating' as const, weight: 14 }, { v: 'resolved' as const, weight: 18 },
      { v: 'ignored' as const, weight: 2 },
    ]).v,
    riskScore: randInt(rng, actor.riskRange[0], actor.riskRange[1]),
    analystNotes: [],
  };
  return { session, raw, ctx };
}

function seedNotes(store: Store, rng: Rng, sessions: Session[]): void {
  const templates: [RegExp, string][] = [
    [/brute force|stuffing/i, 'Persistent source across multiple days. Listed on DATAPLANE_SSH — recommend blocklist sync.'],
    [/post-auth/i, 'Decoy credential accepted; all commands captured as evidence and never executed. Payload fetch blocked at egress.'],
    [/SQL injection/i, 'Classic injection patterns against legacy endpoints. Application is a decoy — nothing to disclose.'],
    [/research/i, 'Documented research crawler (Censys/Shodan class). Marked low priority.'],
    [/scanning/i, 'Recon sweep across all four sensors within 90 seconds.'],
    [/FTP/i, 'Anonymous access attempt with upload probing — webroot is not shared with any real service.'],
    [/Database/i, 'Password guessing against MySQL decoy. Information schema queries captured for evidence.'],
  ];
  for (const s of sessions) {
    if (s.severity !== 'high' && s.severity !== 'critical') continue;
    if (!chance(rng, 0.22)) continue;
    const tpl = templates.find(([re]) => re.test(s.classification));
    s.analystNotes.push({
      id: `NOTE-${hexId(rng, 6)}`,
      author: pick(rng, analystNames),
      createdAt: new Date(new Date(s.startedAt).getTime() + s.durationMs + randInt(rng, 5, 90) * 60_000).toISOString(),
      body: tpl ? tpl[1] : 'Reviewed — behavior consistent with automated tooling.',
    });
  }
}

function deriveIndicators(store: Store, rng: Rng, nowMs: number): void {
  const classCounts = classificationCounter(store);
  const ipEntries = Array.from(store.sources.values())
    .filter((s) => {
      const per = classCounts.get(s.ip);
      return per && !per.has('Known research scanner');
    })
    .sort((a, b) => b.totalSessions - a.totalSessions)
    .slice(0, 14);

  let iocN = 1000;
  const nextIocId = () => `IOC-${(iocN++).toString(16).toUpperCase().padStart(6, '0')}`;

  ipEntries.forEach((intel) => {
    const per = classCounts.get(intel.ip);
    let top = '';
    let max = 0;
    per?.forEach((v, k) => { if (v > max) { max = v; top = k; } });
    intel.topClassification = top;
    const score = Math.min(97, Math.round(34 + Math.log10(intel.totalSessions + 1) * 26 + intel.criticalSessions * 2.2));
    intel.reputation.score = score;
    const listings = blacklistNames.filter((_, bi) => (score - bi * 9) > 52);
    intel.reputation.listings = listings.slice(0, randInt(rng, 1, 3));
    store.indicators.push({
      id: nextIocId(),
      type: 'ip',
      value: intel.ip,
      confidence: Math.max(38, Math.min(97, score + randInt(rng, -6, 6))),
      severity: score > 78 ? 'critical' : score > 60 ? 'high' : score > 45 ? 'medium' : 'low',
      sources: ['honeypot-network', chance(rng, 0.5) ? 'abuseipdb-sync' : 'internal-correlation'],
      firstSeen: intel.reputation.firstSeen,
      lastSeen: intel.reputation.lastSeen,
      occurrenceCount: intel.totalSessions,
      relatedTechniqueIds: [],
      tags: indicatorTagByClassification[top] ?? ['observed'],
      status: 'active',
    });
  });

  const domains: [string, string[], string, number][] = [
    ['cdn-update-check.com', ['T1105', 'T1071.001'], 'malware distribution', 41],
    ['metrics-collector.net', ['T1041', 'T1071.001'], 'c2', 28],
    ['wp-plugins-cache.net', ['T1105'], 'malware distribution', 17],
    ['ntp-sync-services.com', ['T1048'], 'exfiltration', 9],
  ];
  domains.forEach(([value, techniques, tag, base], idx) => {
    const firstSeen = new Date(nowMs - randInt(rng, 6, 26) * DAY).toISOString();
    store.indicators.push({
      id: nextIocId(),
      type: 'domain',
      value,
      confidence: randInt(rng, 62, 88),
      severity: tag === 'c2' ? 'critical' : 'high',
      sources: ['honeypot-network', 'misp-feed'],
      firstSeen,
      lastSeen: new Date(nowMs - randInt(rng, 1, 20) * 3600_000).toISOString(),
      occurrenceCount: base + randInt(rng, 0, 18) + idx,
      relatedTechniqueIds: techniques,
      tags: [tag],
      status: 'active',
    });
  });

  (['Masscan/1.3.2', 'ZGrab/0.1.0', 'python-requests/2.31.0'] as const).forEach((ua) => {
    const firstSeen = new Date(nowMs - randInt(rng, 10, 28) * DAY).toISOString();
    store.indicators.push({
      id: nextIocId(),
      type: 'user-agent',
      value: ua,
      confidence: randInt(rng, 48, 70),
      severity: 'medium',
      sources: ['honeypot-network'],
      firstSeen,
      lastSeen: new Date(nowMs - randInt(rng, 1, 48) * 3600_000).toISOString(),
      occurrenceCount: randInt(rng, 60, 900),
      relatedTechniqueIds: ['T1595'],
      tags: ['scanner'],
      status: 'active',
    });
  });

  (['/tmp/s.sh dropper', 'bot.php webshell'] as const).forEach(() => {
    const firstSeen = new Date(nowMs - randInt(rng, 8, 24) * DAY).toISOString();
    store.indicators.push({
      id: nextIocId(),
      type: 'file-hash',
      value: `sha256:${Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(rng() * 16)]).join('')}`,
      confidence: randInt(rng, 70, 92),
      severity: 'critical',
      sources: ['honeypot-network', 'virustotal-sync'],
      firstSeen,
      lastSeen: new Date(nowMs - randInt(rng, 2, 72) * 3600_000).toISOString(),
      occurrenceCount: randInt(rng, 3, 26),
      relatedTechniqueIds: ['T1105'],
      tags: ['malware', 'dropper'],
      status: 'active',
    });
  });
}

function seedAuditLogs(store: Store, rng: Rng, nowMs: number): void {
  const actions: [string, string, string][] = [
    ['auth.login', 'session', 'SSO sign-in from 10.0.10.24 (analist-01)'],
    ['sensor.profile.updated', 'hp-ssh-01', 'banner updated to SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'],
    ['sensor.profile.updated', 'hp-http-02', 'max sessions raised to 48'],
    ['session.status.changed', 'SES-', 'investigation status set to resolved'],
    ['indicator.created', 'IOC-', 'domain indicator added from MISP feed sync'],
    ['indicator.retired', 'IOC-', 'marked false-positive after analyst review'],
    ['report.generated', 'report', 'weekly summary generated automatically'],
    ['settings.updated', 'settings', 'retention window extended to 30 days'],
    ['integration.synced', 'abuseipdb', 'reputation sync completed (1,204 lookups)'],
    ['export.download', 'indicators', 'STIX 2.1 bundle exported'],
  ];
  for (let i = 0; i < 26; i++) {
    const [action, target, detail] = pick(rng, actions);
    const at = new Date(nowMs - randInt(rng, 1, 7) * DAY - randInt(rng, 0, 23) * HOUR - randInt(rng, 0, 59) * 60_000);
    store.auditLogs.push({
      id: `AUD-${i.toString().padStart(4, '0')}`,
      at: at.toISOString(),
      actor: chance(rng, 0.75) ? pick(rng, analystNames) : 'system',
      action,
      target: action.startsWith('sensor.') ? target : `${target}${hexId(rng, 4)}`,
      detail,
      outcome: chance(rng, 0.97) ? 'success' : 'failure',
    });
  }
  store.auditLogs.sort((a, b) => b.at.localeCompare(a.at));
}

function seedReports(store: Store, nowMs: number): void {
  for (let i = 1; i <= 7; i++) {
    const end = nowMs - i * DAY;
    store.reports.push(buildReport(store, end - DAY, end, 'daily'));
  }
  for (let i = 1; i <= 3; i++) {
    const end = nowMs - i * 7 * DAY;
    store.reports.push(buildReport(store, end - 7 * DAY, end, 'weekly'));
  }
  store.reports.sort((a, b) => b.generatedAt.localeCompare(a.generatedAt));
}

export function generateHistory(seed: number, nowMs: number): Store {
  const rng = mulberry32(seed);
  const store: Store = {
    seed,
    sensors: [],
    sessions: [],
    events: [],
    eventsBySession: new Map(),
    pending: new Map(),
    sources: new Map(),
    indicators: [],
    auditLogs: [],
    reports: [],
    integrations: DEFAULT_INTEGRATIONS,
    settings: { ...DEFAULT_SETTINGS },
    counters: { event: 0, session: 0 },
    ipBook: new IpBook(),
  };
  store.sensors = buildSensors(nowMs);

  for (let daysAgo = 29; daysAgo >= 0; daysAgo--) {
    const dayStart = new Date(nowMs - daysAgo * DAY);
    dayStart.setUTCHours(0, 0, 0, 0);
    const weekday = dayStart.getUTCDay();
    const base = randInt(rng, 300, 420);
    const factor = weekday === 0 || weekday === 6 ? 0.82 : 1;
    const count = Math.round(base * factor);
    for (let i = 0; i < count; i++) {
      const actor = weightedPick(rng, ACTORS);
      // Night bias: more automated activity between 18:00 and 06:00 UTC
      const biased = Math.pow(rng(), 0.62);
      let offsetMs = Math.round(biased * DAY);
      const hour = Math.floor(offsetMs / HOUR);
      if (hour >= 8 && hour < 17 && chance(rng, 0.45)) {
        offsetMs = (offsetMs + 12 * HOUR) % DAY;
      }
      const startMs = dayStart.getTime() + offsetMs;
      if (startMs > nowMs - 2 * 60_000) continue;

      const built = createSessionRecord(store, rng, actor, startMs);
      const isActiveWindow = startMs > nowMs - 9 * 60_000;
      const emitAll = !isActiveWindow;
      store.eventsBySession.set(built.session.id, []);

      if (emitAll) {
        built.session.endedAt = new Date(startMs + built.session.durationMs).toISOString();
        for (const ev of built.raw) {
          emitEvent(store, built.session, ev, startMs + ev.offsetMs);
        }
      } else {
        built.session.status = 'active';
        built.session.endedAt = null;
        built.session.durationMs = nowMs - startMs;
        const first = built.raw.shift();
        if (first) emitEvent(store, built.session, first, startMs + first.offsetMs);
        store.pending.set(built.session.id, { raw: built.raw, ctx: built.ctx });
      }
      registerSession(store, built.session);
    }
  }

  store.sessions.sort((a, b) => a.startedAt.localeCompare(b.startedAt));
  store.events.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  // Rebuild reputation + indicators now that all sources are known
  store.indicators = [];
  deriveIndicators(store, rng, nowMs);
  for (const intel of store.sources.values()) {
    if (intel.reputation.score === 0) {
      const per = classificationCounter(store).get(intel.ip);
      let top = '';
      let max = 0;
      per?.forEach((v, k) => { if (v > max) { max = v; top = k; } });
      intel.topClassification = top || 'Unclassified';
      const score = Math.min(97, Math.round(30 + Math.log10(intel.totalSessions + 1) * 24 + intel.criticalSessions * 2));
      intel.reputation.score = intel.topClassification === 'Known research scanner' ? Math.min(score, 34) : score;
      intel.reputation.listings = intel.reputation.score > 58
        ? blacklistNames.slice(0, Math.max(1, Math.round((intel.reputation.score - 50) / 14)))
        : [];
    }
  }

  seedNotes(store, rng, store.sessions);
  seedAuditLogs(store, rng, nowMs);
  seedReports(store, nowMs);

  // Recompute 24h event counts per sensor from scratch (emitEvent increments live-only counts)
  const since24h = nowMs - DAY;
  for (const s of store.sensors) s.events24h = 0;
  for (const ev of store.events) {
    if (new Date(ev.timestamp).getTime() >= since24h) {
      const s = store.sensors.find((x) => x.id === ev.sensorId);
      if (s) s.events24h++;
    }
  }
  store.settings.retentionUsedGb = Math.round(store.events.length * 0.000421 * 10) / 10;

  return store;
}

export const HISTORY_SEED = 1337;
