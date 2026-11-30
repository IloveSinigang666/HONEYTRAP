/** Generated investigation reports (daily / weekly) from aggregate telemetry. */

import type { Report, ReportBlock } from '@honeypot/shared';
import { PROTOCOL_LABELS } from '@honeypot/shared';
import { Store } from './store';
import { eventsInRange, sessionsInRange, techniqueObservations, uniqueIps } from './aggregate';

const DAY = 24 * 3_600_000;

export function buildReport(store: Store, fromMs: number, toMs: number, type: 'daily' | 'weekly'): Report {
  const events = eventsInRange(store, fromMs, toMs);
  const sessions = sessionsInRange(store, fromMs, toMs);
  const uniqueSources = uniqueIps(store, fromMs, toMs);
  const criticalEvents = events.filter((e) => e.severity === 'critical').length;
  const highEvents = events.filter((e) => e.severity === 'high').length;
  const techniques = techniqueObservations(store, fromMs, toMs, 6);

  const perProtocol = new Map<string, { sessions: number; events: number; sources: Set<string> }>();
  for (const s of sessions) {
    const cur = perProtocol.get(s.protocol) ?? { sessions: 0, events: 0, sources: new Set<string>() };
    cur.sessions++;
    cur.sources.add(s.sourceIp);
    perProtocol.set(s.protocol, cur);
  }
  for (const e of events) {
    const cur = perProtocol.get(e.protocol);
    if (cur) cur.events++;
  }

  const blocks: ReportBlock[] = [
    {
      kind: 'kpi-row',
      items: [
        { label: 'Interactions observed', value: events.length.toLocaleString('en-US') },
        { label: 'Unique source IPs', value: uniqueSources.toLocaleString('en-US') },
        { label: 'Sessions', value: sessions.length.toLocaleString('en-US') },
        { label: 'Critical / high events', value: `${criticalEvents} / ${highEvents}`, tone: criticalEvents > 0 ? 'negative' : 'default' },
      ],
    },
    {
      kind: 'paragraph',
      title: 'Executive summary',
      text: `Between the reporting window start and end, the honeypot network observed ${events.length.toLocaleString('en-US')} interactions across ${sessions.length.toLocaleString('en-US')} sessions from ${uniqueSources.toLocaleString('en-US')} unique source addresses. The most prevalent behavioral classification was "${techniques[0] ? dominantClassification(store, sessions) : 'n/a'}". ${criticalEvents > 0 ? `${criticalEvents} critical-severity events require analyst review; all captured payloads remain inert evidence and were never executed.` : 'No critical-severity events were observed in this window.'}`,
    },
    {
      kind: 'table',
      title: 'Most frequently observed MITRE ATT&CK techniques',
      columns: ['Technique', 'Name', 'Observations', 'Sessions', 'Confidence'],
      rows: techniques.map((t) => [t.techniqueId, t.name, String(t.count), String(t.sessionCount), `${t.confidence}%`]),
    },
    {
      kind: 'table',
      title: 'Protocol activity',
      columns: ['Protocol', 'Sessions', 'Events', 'Unique sources'],
      rows: ['ssh', 'http', 'ftp', 'mysql'].map((p) => {
        const cur = perProtocol.get(p);
        return [PROTOCOL_LABELS[p as keyof typeof PROTOCOL_LABELS], String(cur?.sessions ?? 0), String(cur?.events ?? 0), String(cur?.sources.size ?? 0)];
      }),
    },
    {
      kind: 'table',
      title: 'Sensor performance',
      columns: ['Sensor', 'Status', 'Uptime', 'Events (24h)', 'Last heartbeat'],
      rows: store.sensors.map((s) => [s.name, s.status, `${s.uptimePct.toFixed(2)}%`, String(s.events24h), s.lastHeartbeat]),
    },
    {
      kind: 'list',
      title: 'Notable indicators',
      items: store.indicators
        .filter((i) => i.status === 'active' && (i.severity === 'critical' || i.severity === 'high'))
        .slice(0, 5)
        .map((i) => `${i.value} — ${i.type}, confidence ${i.confidence}%, ${i.occurrenceCount} occurrences (${i.tags.join(', ')})`),
    },
    {
      kind: 'paragraph',
      title: 'Threat intelligence summary',
      text: `${store.indicators.filter((i) => i.status === 'active').length} active indicators are under management. IP reputation enrichment reflects observed session volume and listings on synthetic blocklists; geographic attribution is approximate and derived from source metadata, not proof of origin. Evidence captured in this window was sanitized at ingest: ${store.settings.redactPasswords ? 'credentials were redacted' : 'credential redaction is disabled (not recommended)'}.`,
    },
  ];

  return {
    id: `RPT-${Date.now().toString(36).toUpperCase()}`,
    type,
    title: `${type === 'daily' ? 'Daily' : 'Weekly'} activity summary — ${new Date(fromMs).toISOString().slice(0, 10)}`,
    periodStart: new Date(fromMs).toISOString(),
    periodEnd: new Date(toMs).toISOString(),
    generatedAt: new Date().toISOString(),
    blocks,
  };
}

function dominantClassification(store: Store, sessions: ReturnType<Store['sessions']['filter']>): string {
  const counts = new Map<string, number>();
  for (const s of sessions) counts.set(s.classification, (counts.get(s.classification) ?? 0) + 1);
  let top = 'n/a';
  let max = 0;
  counts.forEach((v, k) => { if (v > max) { max = v; top = k; } });
  return top;
}

export function reportToMarkdown(report: Report): string {
  const lines: string[] = [
    `# ${report.title}`,
    '',
    `- **Type:** ${report.type}`,
    `- **Period:** ${report.periodStart} → ${report.periodEnd}`,
    `- **Generated:** ${report.generatedAt}`,
    '',
  ];
  for (const b of report.blocks) {
    if (b.kind === 'kpi-row') {
      lines.push('## Key metrics', '', '| Metric | Value |', '| --- | --- |');
      for (const it of b.items) lines.push(`| ${it.label} | ${it.value} |`);
      lines.push('');
    } else if (b.kind === 'paragraph') {
      lines.push(`## ${b.title}`, '', b.text, '');
    } else if (b.kind === 'table') {
      lines.push(`## ${b.title}`, '', `| ${b.columns.join(' | ')} |`, `| ${b.columns.map(() => '---').join(' | ')} |`);
      for (const row of b.rows) lines.push(`| ${row.join(' | ')} |`);
      lines.push('');
    } else {
      lines.push(`## ${b.title}`, '');
      for (const it of b.items) lines.push(`- ${it}`);
      lines.push('');
    }
  }
  lines.push('---', 'Generated by the Honeypot Network prototype on synthetic telemetry.', '');
  return lines.join('\n');
}

export const REPORT_DAY = DAY;
