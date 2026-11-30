/** REST API — the contract the production Go backend will implement. */

import { Router, Request, Response } from 'express';
import type {
  AttackMatrixPayload, InvestigationStatus, ListQuery, NotificationItem, Paged, RangeKey,
  SearchResults, SecurityEvent, Session, SessionDetail, SessionDetail as SessionDetailT,
  SourceIntel, TechniqueObservation,
} from '@honeypot/shared';
import {
  ATTACK_TACTICS, ATTACK_TECHNIQUE_BY_ID, ATTACK_TECHNIQUES,
} from './data/attack';
import {
  buildAnalytics, buildOverview, eventsInRange, geoBuckets, RANGE_MS, rangeWindow,
  sessionsInRange, techniqueObservations, uniqueIps,
} from './aggregate';
import { buildReport, reportToMarkdown, REPORT_DAY } from './reporting';
import { logAudit, Store } from './store';
import { analystNames } from './data/lexicon';

const HOUR = 3_600_000;
const RANGES: RangeKey[] = ['24h', '7d', '30d'];

function q1(req: Request, name: string): string | undefined {
  const v = req.query[name];
  if (Array.isArray(v)) return typeof v[0] === 'string' ? v[0] : undefined;
  return typeof v === 'string' ? v : undefined;
}

function qNum(req: Request, name: string, def: number): number {
  const v = q1(req, name);
  if (!v) return def;
  const n = Number(v);
  return Number.isFinite(n) ? n : def;
}

function parseRange(req: Request): RangeKey {
  const v = q1(req, 'range');
  return v && (RANGES as string[]).includes(v) ? (v as RangeKey) : '24h';
}

function sortBy<T>(items: T[], key: (t: T) => number | string, order: 'asc' | 'desc'): T[] {
  const sorted = [...items].sort((a, b) => {
    const ka = key(a);
    const kb = key(b);
    if (ka < kb) return -1;
    if (ka > kb) return 1;
    return 0;
  });
  return order === 'desc' ? sorted.reverse() : sorted;
}

function paginate<T>(items: T[], req: Request): Paged<T> {
  const page = Math.max(1, qNum(req, 'page', 1));
  const pageSize = Math.min(100, Math.max(1, qNum(req, 'pageSize', 20)));
  return {
    items: items.slice((page - 1) * pageSize, page * pageSize),
    total: items.length,
    page,
    pageSize,
  };
}

function rangeMs(req: Request, nowMs: number): { fromMs: number; toMs: number } {
  const fromQ = qNum(req, 'from', 0);
  const toQ = qNum(req, 'to', 0);
  if (fromQ && toQ) return { fromMs: fromQ, toMs: toQ };
  return rangeWindow(parseRange(req), nowMs);
}

function csvEscape(v: string): string {
  return `"${String(v).replace(/"/g, '""')}"`;
}

function toCsv(headers: string[], rows: string[][]): string {
  return [headers.map(csvEscape).join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join('\r\n');
}

function uuidFromSeed(seed: string): string {
  const hex = (seed.replace(/[^0-9a-fA-F]/g, '').toLowerCase().slice(0, 30) + '000000000000000000000000000000').slice(0, 30);
  const v = '4' + hex.slice(1, 4);
  const w = '8' + hex.slice(5, 8);
  return `${hex.slice(0, 8).padEnd(8, '0')}-${v}-${w}-${hex.slice(8, 12).padEnd(4, '0')}-${hex.slice(12, 24).padEnd(12, '0')}`;
}

function stixPattern(type: string, value: string): string {
  switch (type) {
    case 'ip': return `[ipv4-addr:value = '${value}']`;
    case 'domain': return `[domain-name:value = '${value}']`;
    case 'url': return `[url:value = '${value}']`;
    case 'file-hash': return `[file:hashes.'SHA-256' = '${value.replace('sha256:', '')}']`;
    default: return `[x-honeypot-user-agent:value = '${value}']`;
  }
}

export function createRouter(store: Store): Router {
  const router = Router();
  const nowMs = () => Date.now();

  router.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', uptimeSec: Math.round(process.uptime()), sessions: store.sessions.length, events: store.events.length });
  });

  /* ---------------- Overview & analytics ---------------- */

  router.get('/overview', (req: Request, res: Response) => {
    res.json(buildOverview(store, parseRange(req), nowMs()));
  });

  router.get('/analytics', (req: Request, res: Response) => {
    res.json(buildAnalytics(store, parseRange(req), nowMs()));
  });

  router.get('/geo', (req: Request, res: Response) => {
    const { fromMs, toMs } = rangeMs(req, nowMs());
    res.json(geoBuckets(store, fromMs, toMs, Math.min(200, qNum(req, 'limit', 60))));
  });

  /* ---------------- Sessions ---------------- */

  router.get('/sessions', (req: Request, res: Response) => {
    const { fromMs, toMs } = rangeMs(req, nowMs());
    let list = sessionsInRange(store, fromMs, toMs);
    const q = q1(req, 'q')?.toLowerCase();
    const protocol = q1(req, 'protocol');
    const severity = q1(req, 'severity');
    const status = q1(req, 'status');
    const investigation = q1(req, 'investigation');

    if (q) {
      list = list.filter((s) =>
        s.id.toLowerCase().includes(q) ||
        s.sourceIp.toLowerCase().includes(q) ||
        s.classification.toLowerCase().includes(q) ||
        s.sensorId.toLowerCase().includes(q));
    }
    if (protocol && protocol !== 'all') list = list.filter((s) => s.protocol === protocol);
    if (severity && severity !== 'all') list = list.filter((s) => s.severity === severity);
    if (status && status !== 'all') list = list.filter((s) => s.status === status);
    if (investigation && investigation !== 'all') list = list.filter((s) => s.investigationStatus === investigation);

    const sort = q1(req, 'sort') ?? 'startedAt';
    const order = (q1(req, 'order') ?? 'desc') as 'asc' | 'desc';
    const sortKey: (s: Session) => string | number =
      sort === 'riskScore' ? (s) => s.riskScore :
      sort === 'eventCount' ? (s) => s.eventCount :
      (s) => s.startedAt;
    list = sortBy(list, sortKey, order);
    res.json(paginate(list, req));
  });

  router.get('/sessions/:id', (req: Request, res: Response) => {
    const session = store.sessions.find((s) => s.id === req.params.id);
    if (!session) { res.status(404).json({ error: 'session not found' }); return; }
    const events = store.eventsBySession.get(session.id) ?? [];
    const source = store.sources.get(session.sourceIp);
    const relatedIndicators = store.indicators.filter(
      (i) => i.value === session.sourceIp ||
        (i.type !== 'ip' && i.relatedTechniqueIds.some((t) => session.techniqueIds.includes(t))),
    ).slice(0, 8);
    const detail: SessionDetailT = {
      session,
      events: sortBy(events, (e) => e.timestamp, 'asc'),
      source: source as SourceIntel,
      relatedIndicators,
    };
    res.json(detail);
  });

  const VALID_STATUSES: InvestigationStatus[] = ['new', 'triage', 'investigating', 'resolved', 'ignored'];

  router.patch('/sessions/:id', (req: Request, res: Response) => {
    const session = store.sessions.find((s) => s.id === req.params.id);
    if (!session) { res.status(404).json({ error: 'session not found' }); return; }
    const status = req.body?.investigationStatus as InvestigationStatus;
    if (!VALID_STATUSES.includes(status)) { res.status(400).json({ error: 'invalid investigationStatus' }); return; }
    const before = session.investigationStatus;
    session.investigationStatus = status;
    logAudit(store, 'A. Reyes', 'session.status.changed', session.id, `investigation status changed from ${before} to ${status}`);
    res.json(session);
  });

  router.post('/sessions/:id/notes', (req: Request, res: Response) => {
    const session = store.sessions.find((s) => s.id === req.params.id);
    if (!session) { res.status(404).json({ error: 'session not found' }); return; }
    const body = String(req.body?.body ?? '').trim();
    if (!body) { res.status(400).json({ error: 'body required' }); return; }
    const note = {
      id: `NOTE-${Date.now().toString(36).toUpperCase()}`,
      author: pickAuthor(),
      createdAt: new Date().toISOString(),
      body: body.slice(0, 2000),
    };
    session.analystNotes.push(note);
    logAudit(store, note.author, 'session.note.added', session.id, `analyst note added (${body.length} chars)`);
    res.json(session);
  });

  /* ---------------- Sensors ---------------- */

  router.get('/sensors', (_req: Request, res: Response) => {
    res.json(store.sensors);
  });

  router.patch('/sensors/:id', (req: Request, res: Response) => {
    const sensor = store.sensors.find((s) => s.id === req.params.id);
    if (!sensor) { res.status(404).json({ error: 'sensor not found' }); return; }
    const profile = req.body?.profile;
    if (profile && typeof profile === 'object') {
      const p = sensor.profile;
      if (typeof profile.banner === 'string') p.banner = profile.banner.slice(0, 120);
      if (typeof profile.osFingerprint === 'string') p.osFingerprint = profile.osFingerprint.slice(0, 60);
      if (typeof profile.maxSessions === 'number') p.maxSessions = Math.min(256, Math.max(1, Math.round(profile.maxSessions)));
      if (typeof profile.promptDelayMs === 'number') p.promptDelayMs = Math.min(10_000, Math.max(0, Math.round(profile.promptDelayMs)));
      if (Array.isArray(profile.decoyCredentials)) p.decoyCredentials = profile.decoyCredentials.slice(0, 16).map(String);
      if (typeof profile.enabled === 'boolean') p.enabled = profile.enabled;
    }
    if (typeof req.body?.enabled === 'boolean') sensor.profile.enabled = req.body.enabled;
    logAudit(store, 'A. Reyes', 'sensor.profile.updated', sensor.id, `profile updated (enabled: ${sensor.profile.enabled})`);
    res.json(sensor);
  });

  /* ---------------- Threat intelligence ---------------- */

  router.get('/sources', (req: Request, res: Response) => {
    let list = Array.from(store.sources.values());
    const q = q1(req, 'q')?.toLowerCase();
    if (q) list = list.filter((s) => s.ip.includes(q) || s.geo.country.toLowerCase().includes(q) || s.geo.isp.toLowerCase().includes(q) || s.geo.asn.toLowerCase().includes(q));
    const sort = q1(req, 'sort') ?? 'sessions';
    const order = (q1(req, 'order') ?? 'desc') as 'asc' | 'desc';
    const key: (s: SourceIntel) => string | number =
      sort === 'score' ? (s) => s.reputation.score :
      sort === 'lastSeen' ? (s) => s.reputation.lastSeen :
      sort === 'firstSeen' ? (s) => s.reputation.firstSeen :
      sort === 'ip' ? (s) => s.ip :
      (s) => s.totalSessions;
    list = sortBy(list, key, order);
    res.json(paginate(list, req));
  });

  router.get('/indicators', (req: Request, res: Response) => {
    let list = [...store.indicators];
    const q = q1(req, 'q')?.toLowerCase();
    const type = q1(req, 'type');
    const status = q1(req, 'status');
    const minConfidence = qNum(req, 'minConfidence', 0);
    if (q) list = list.filter((i) => i.value.toLowerCase().includes(q) || i.tags.some((t) => t.includes(q)));
    if (type && type !== 'all') list = list.filter((i) => i.type === type);
    if (status && status !== 'all') list = list.filter((i) => i.status === status);
    list = list.filter((i) => i.confidence >= minConfidence);
    const sort = q1(req, 'sort') ?? 'lastSeen';
    const order = (q1(req, 'order') ?? 'desc') as 'asc' | 'desc';
    const key: (i: (typeof list)[number]) => string | number =
      sort === 'confidence' ? (i) => i.confidence :
      sort === 'occurrenceCount' ? (i) => i.occurrenceCount :
      sort === 'firstSeen' ? (i) => i.firstSeen :
      (i) => i.lastSeen;
    list = sortBy(list, key, order);
    res.json(paginate(list, req));
  });

  router.post('/indicators', (req: Request, res: Response) => {
    const { type, value, confidence, severity, tags } = req.body ?? {};
    const validTypes = ['ip', 'domain', 'url', 'user-agent', 'file-hash'];
    if (!validTypes.includes(type) || !value) { res.status(400).json({ error: 'type and value required' }); return; }
    const now = new Date().toISOString();
    store.indicators.unshift({
      id: `IOC-${Date.now().toString(36).toUpperCase()}`,
      type, value: String(value).slice(0, 300),
      confidence: Math.min(100, Math.max(0, Number(confidence ?? 60))),
      severity: severity ?? 'medium',
      sources: ['analyst-created'],
      firstSeen: now, lastSeen: now,
      occurrenceCount: 0,
      relatedTechniqueIds: [],
      tags: Array.isArray(tags) ? tags.slice(0, 8).map(String) : [],
      status: 'active',
    });
    logAudit(store, 'A. Reyes', 'indicator.created', String(value).slice(0, 60), `manual ${type} indicator created`);
    res.status(201).json({ ok: true });
  });

  router.patch('/indicators/:id', (req: Request, res: Response) => {
    const ind = store.indicators.find((i) => i.id === req.params.id);
    if (!ind) { res.status(404).json({ error: 'indicator not found' }); return; }
    const status = req.body?.status;
    if (!['active', 'retired', 'false-positive'].includes(status)) { res.status(400).json({ error: 'invalid status' }); return; }
    ind.status = status;
    logAudit(store, 'A. Reyes', status === 'false-positive' ? 'indicator.retired' : 'indicator.updated', ind.id, `status set to ${status}`);
    res.json(ind);
  });

  /* ---------------- MITRE ATT&CK ---------------- */

  router.get('/attack/catalog', (_req: Request, res: Response) => {
    res.json({ tactics: ATTACK_TACTICS, techniques: ATTACK_TECHNIQUES });
  });

  router.get('/attack/matrix', (req: Request, res: Response) => {
    const { fromMs, toMs } = rangeMs(req, nowMs());
    const observations: Record<string, TechniqueObservation> = {};
    for (const o of techniqueObservations(store, fromMs, toMs)) observations[o.techniqueId] = o;
    const payload: AttackMatrixPayload = {
      tactics: ATTACK_TACTICS,
      techniques: ATTACK_TECHNIQUES,
      observations,
      observedCount: Object.keys(observations).length,
      totalTechniques: ATTACK_TECHNIQUES.length,
    };
    res.json(payload);
  });

  router.get('/attack/techniques/:id/sessions', (req: Request, res: Response) => {
    const tid = req.params.id;
    const tech = ATTACK_TECHNIQUE_BY_ID[tid];
    if (!tech) { res.status(404).json({ error: 'technique not found' }); return; }
    const { fromMs, toMs } = rangeMs(req, nowMs());
    const sessions = sortBy(
      sessionsInRange(store, fromMs, toMs).filter((s) => s.techniqueIds.includes(tid)),
      (s) => s.startedAt, 'desc',
    ).slice(0, Math.min(20, qNum(req, 'limit', 8)));
    res.json({ technique: tech, sessions });
  });

  router.get('/attack/layer', (req: Request, res: Response) => {
    const { fromMs, toMs } = rangeMs(req, nowMs());
    const observations = techniqueObservations(store, fromMs, toMs);
    const max = Math.max(1, ...observations.map((o) => o.count));
    const tacticSlug: Record<string, string> = {
      TA0043: 'reconnaissance', TA0001: 'initial-access', TA0002: 'execution', TA0003: 'persistence',
      TA0011: 'command-and-control', TA0006: 'credential-access', TA0007: 'discovery',
      TA0008: 'lateral-movement', TA0010: 'exfiltration', TA0040: 'impact',
    };
    const layer = {
      name: 'Honeypot Network — observed techniques',
      versions: { attack: '15', navigator: '5.1.0', layer: '4.5' },
      domain: 'enterprise-attack',
      description: `Techniques observed by the honeypot network (${new Date(fromMs).toISOString().slice(0, 10)} → ${new Date(toMs).toISOString().slice(0, 10)}). Scores are normalized observation counts from synthetic telemetry.`,
      filters: { platforms: ['Linux', 'Windows', 'Network', 'PRE'] },
      layout: { layout: 'side' },
      techniques: observations.flatMap((o) =>
        o.tacticIds.map((ta) => ({
          techniqueID: o.techniqueId,
          tactic: tacticSlug[ta] ?? 'reconnaissance',
          score: Math.max(1, Math.round((o.count / max) * 100)),
          comment: `${o.count} observations · confidence ${o.confidence}%`,
        }))),
      gradient: {
        colors: ['#E8EEF5', '#B9CDE0', '#7FA0C0', '#4A7098', '#284C73'],
        minValue: 0, maxValue: 100,
      },
      legendItems: [],
    };
    res.json(layer);
  });

  /* ---------------- Reports ---------------- */

  router.get('/reports', (req: Request, res: Response) => {
    let list = [...store.reports];
    const type = q1(req, 'type');
    if (type && type !== 'all') list = list.filter((r) => r.type === type);
    list.sort((a, b) => b.generatedAt.localeCompare(a.generatedAt));
    res.json(list);
  });

  router.post('/reports/generate', (req: Request, res: Response) => {
    const type = req.body?.type === 'weekly' ? 'weekly' : 'daily';
    const dateMs = req.body?.date ? new Date(req.body.date).getTime() : nowMs() - REPORT_DAY;
    const end = type === 'daily' ? dateMs + REPORT_DAY : dateMs;
    const start = end - (type === 'daily' ? REPORT_DAY : 7 * REPORT_DAY);
    const report = buildReport(store, Math.min(start, nowMs() - REPORT_DAY), Math.min(end, nowMs()), type);
    store.reports.unshift(report);
    logAudit(store, 'A. Reyes', 'report.generated', report.id, `${type} report generated for ${report.periodStart.slice(0, 10)}`);
    res.status(201).json(report);
  });

  router.get('/reports/:id', (req: Request, res: Response) => {
    const report = store.reports.find((r) => r.id === req.params.id);
    if (!report) { res.status(404).json({ error: 'report not found' }); return; }
    res.json(report);
  });

  router.get('/export/report/:id.md', (req: Request, res: Response) => {
    const report = store.reports.find((r) => r.id === req.params.id);
    if (!report) { res.status(404).json({ error: 'report not found' }); return; }
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${report.id}.md"`);
    res.send(reportToMarkdown(report));
  });

  /* ---------------- Exports ---------------- */

  router.get('/export/indicators.csv', (_req: Request, res: Response) => {
    const rows = store.indicators.map((i) => [
      i.id, i.type, i.value, String(i.confidence), i.severity, i.status,
      i.sources.join('; '), i.firstSeen, i.lastSeen, String(i.occurrenceCount),
      i.tags.join('; '), i.relatedTechniqueIds.join('; '),
    ]);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="indicators.csv"');
    res.send(toCsv(['id', 'type', 'value', 'confidence', 'severity', 'status', 'sources', 'firstSeen', 'lastSeen', 'occurrences', 'tags', 'relatedTechniques'], rows));
  });

  router.get('/export/indicators.stix', (_req: Request, res: Response) => {
    const created = new Date().toISOString();
    const identityId = `identity--${uuidFromSeed('honeypot-network')}`;
    const objects: Record<string, unknown>[] = [
      {
        type: 'identity', spec_version: '2.1', id: identityId,
        name: 'Honeypot Network (prototype)', identity_class: 'system',
        created, modified: created,
      },
      ...store.indicators.filter((i) => i.status === 'active').map((i) => ({
        type: 'indicator', spec_version: '2.1', id: `indicator--${uuidFromSeed(i.id)}`,
        created: i.firstSeen, modified: i.lastSeen,
        name: `${i.type} — ${i.value.slice(0, 80)}`,
        description: `Observed ${i.occurrenceCount} times across honeypot sensors. Tags: ${i.tags.join(', ') || 'none'}. Related ATT&CK: ${i.relatedTechniqueIds.join(', ') || 'n/a'}. Source: synthetic telemetry (prototype).`,
        pattern: stixPattern(i.type, i.value),
        pattern_type: 'stix',
        valid_from: i.firstSeen,
        labels: ['malicious-activity'],
        confidence: i.confidence,
        x_honeypot_severity: i.severity,
        x_honeypot_tags: i.tags,
      })),
    ];
    res.setHeader('Content-Type', 'application/stix+json; version=2.1');
    res.setHeader('Content-Disposition', 'attachment; filename="indicators.stix.json"');
    res.json({ type: 'bundle', id: `bundle--${uuidFromSeed('bundle' + created)}`, objects });
  });

  router.get('/export/events.csv', (req: Request, res: Response) => {
    const { fromMs, toMs } = rangeMs(req, nowMs());
    const limit = Math.min(20_000, qNum(req, 'limit', 5_000));
    const rows = eventsInRange(store, fromMs, toMs).slice(0, limit).map((e) => [
      e.id, e.timestamp, e.protocol, e.sensorId, e.sourceIp, e.type, e.severity,
      e.summary, e.techniqueIds.join('; '), String(e.detail.redactedCount),
    ]);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="events.csv"');
    res.send(toCsv(['id', 'timestamp', 'protocol', 'sensor', 'sourceIp', 'type', 'severity', 'summary', 'techniques', 'redactedFields'], rows));
  });

  /* ---------------- Administration ---------------- */

  router.get('/audit-logs', (req: Request, res: Response) => {
    let list = [...store.auditLogs];
    const q = q1(req, 'q')?.toLowerCase();
    if (q) list = list.filter((l) => l.actor.toLowerCase().includes(q) || l.action.toLowerCase().includes(q) || l.target.toLowerCase().includes(q) || l.detail.toLowerCase().includes(q));
    res.json(paginate(list, req));
  });

  router.get('/settings', (_req: Request, res: Response) => {
    res.json(store.settings);
  });

  router.patch('/settings', (req: Request, res: Response) => {
    const allowed: (keyof typeof store.settings)[] = [
      'retentionDays', 'redactPasswords', 'sanitizeUserAgents', 'hashIpsInExports',
      'liveStreamEnabled', 'streamMinIntervalMs', 'streamMaxIntervalMs', 'retentionTotalGb',
    ];
    const changes: string[] = [];
    for (const key of allowed) {
      const v = (req.body ?? {})[key];
      if (v !== undefined) {
        (store.settings as unknown as Record<string, unknown>)[key] = typeof store.settings[key] === 'number' ? Number(v) : Boolean(v);
        changes.push(String(key));
      }
    }
    if (changes.length) logAudit(store, 'A. Reyes', 'settings.updated', 'settings', `updated: ${changes.join(', ')}`);
    res.json(store.settings);
  });

  router.get('/integrations', (_req: Request, res: Response) => {
    res.json(store.integrations);
  });

  router.patch('/integrations/:key', (req: Request, res: Response) => {
    const integ = store.integrations.find((i) => i.key === req.params.key);
    if (!integ) { res.status(404).json({ error: 'integration not found' }); return; }
    const status = req.body?.status;
    if (['connected', 'disconnected'].includes(status)) {
      integ.status = status;
      integ.lastSync = status === 'connected' ? new Date().toISOString() : '';
      if (status === 'connected' && !integ.keyLast4) integ.keyLast4 = Math.random().toString(16).slice(2, 6);
      logAudit(store, 'A. Reyes', 'integration.updated', integ.name, `integration ${status}`);
    }
    res.json(integ);
  });

  /* ---------------- Search & notifications ---------------- */

  router.get('/search', (req: Request, res: Response) => {
    const q = (q1(req, 'q') ?? '').toLowerCase().trim();
    if (!q || q.length < 2) {
      res.json({ sessions: [], indicators: [], techniques: [], sensors: [] });
      return;
    }
    const results: SearchResults = {
      sessions: store.sessions
        .filter((s) => s.id.toLowerCase().includes(q) || s.sourceIp.toLowerCase().includes(q) || s.classification.toLowerCase().includes(q))
        .slice(-5).reverse()
        .map((s) => ({ id: s.id, sourceIp: s.sourceIp, classification: s.classification, severity: s.severity, protocol: s.protocol })),
      indicators: store.indicators.filter((i) => i.value.toLowerCase().includes(q)).slice(0, 5)
        .map((i) => ({ id: i.id, value: i.value, type: i.type, severity: i.severity })),
      techniques: ATTACK_TECHNIQUES.filter((t) => t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)).slice(0, 5)
        .map((t) => ({ id: t.id, name: t.name })),
      sensors: store.sensors.filter((s) => s.name.includes(q) || s.id.includes(q)).slice(0, 5)
        .map((s) => ({ id: s.id, name: s.name, protocol: s.protocol, status: s.status })),
    };
    res.json(results);
  });

  router.get('/notifications', (_req: Request, res: Response) => {
    const items: NotificationItem[] = store.events
      .filter((e) => e.severity === 'critical' || e.severity === 'high')
      .slice(-8)
      .reverse()
      .map((e) => ({
        id: e.id,
        title: e.summary.length > 90 ? e.summary.slice(0, 87) + '…' : e.summary,
        severity: e.severity,
        at: e.timestamp,
        sessionId: e.sessionId,
        protocol: e.protocol,
      }));
    res.json(items);
  });

  /* ---------------- Live stream support ---------------- */

  router.get('/stream/backlog', (_req: Request, res: Response) => {
    const events: SecurityEvent[] = store.events.slice(-40);
    res.json({ events });
  });

  return router;
}

function pickAuthor(): string {
  return analystNames[Math.floor(Math.random() * analystNames.length)];
}

export type { ListQuery };
