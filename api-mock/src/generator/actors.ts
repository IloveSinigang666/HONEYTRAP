/**
 * Actor behavior profiles. Each profile generates believable event sequences
 * for one observed session. All outputs are inert, sanitized strings — captured
 * commands are evidence only and are never executed.
 */

import type { Protocol, Severity } from '@honeypot/shared';
import { Rng, pick, randInt, chance, weightedPick, skewLow } from '../rng';
import {
  sshUsers, decoyAcceptUsers, sshCommandsBenign, sshCommandsPostExploit, sshCommandsRecon,
  externalHosts, httpPathsBenign, httpPathsProbe, httpAuthPaths, sqliPatterns, xssPatterns,
  traversalPaths, userAgentStrings, ftpCommands, ftpUploadFiles, mysqlUsers,
  mysqlQueriesSuspicious,
} from '../data/lexicon';

export interface ActorCtx {
  /** Host used in malware-fetch command strings, e.g. "cdn-update-check.com". */
  pickHost(): string;
  /** Stable external IP string for "download from this attacker infra" flavor. */
  pickHostIp(): string;
  /** Weighted user agent for HTTP events. */
  pickUserAgent(): string;
}

export interface RawEvent {
  offsetMs: number;
  type: string;
  summary: string;
  severity: Severity;
  fields: Record<string, string>;
  redactedCount?: number;
  techniqueIds: string[];
}

export interface ActorProfile {
  key: string;
  label: string;
  protocols: Protocol[];
  weight: number;
  eventsRange: [number, number];
  durationRange: [number, number]; // ms
  confidenceRange: [number, number];
  riskRange: [number, number];
  gen(rng: Rng, ctx: ActorCtx): RawEvent[];
}

function weightedUser(rng: Rng, list: [string, number][]): string {
  return weightedPick(rng, list.map(([v, w]) => ({ v, weight: w }))).v;
}

function userFromPool(rng: Rng): string {
  return weightedUser(rng, sshUsers);
}

function redact(v: string): string {
  return '[REDACTED]';
}

export const ACTORS: ActorProfile[] = [
  {
    key: 'ssh-bruteforce',
    label: 'Credential brute force',
    protocols: ['ssh'],
    weight: 26,
    eventsRange: [6, 42],
    durationRange: [30_000, 1_200_000],
    confidenceRange: [0.82, 0.96],
    riskRange: [55, 85],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      const n = randInt(rng, 6, 42);
      const distinctUsers = new Set<string>();
      let offset = randInt(rng, 200, 2_500);
      for (let i = 0; i < n; i++) {
        const user = userFromPool(rng);
        distinctUsers.add(user);
        const method = chance(rng, 0.85) ? 'password' : 'keyboard-interactive';
        events.push({
          offsetMs: offset,
          type: 'auth.failure',
          summary: `Password authentication failed for user '${user}'`,
          severity: i === n - 1 ? 'low' : 'medium',
          fields: { method, user, password: redact('x'), attemptsRemaining: String(randInt(rng, 0, 3)) },
          redactedCount: 1,
          techniqueIds: ['T1110', 'T1110.001'],
        });
        offset += randInt(rng, 150, 4_500);
      }
      if (distinctUsers.size > 6) {
        events.push({
          offsetMs: offset,
          type: 'auth.pattern.spray',
          summary: `Failures observed across ${distinctUsers.size} distinct usernames`,
          severity: 'medium',
          fields: { distinctUsers: String(distinctUsers.size) },
          techniqueIds: ['T1110.003'],
        });
      }
      return events;
    },
  },
  {
    key: 'ssh-postauth',
    label: 'Post-auth shell activity',
    protocols: ['ssh'],
    weight: 4,
    eventsRange: [4, 12],
    durationRange: [60_000, 900_000],
    confidenceRange: [0.72, 0.9],
    riskRange: [78, 96],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      const user = weightedUser(rng, decoyAcceptUsers);
      let offset = randInt(rng, 1_000, 4_000);
      events.push({
        offsetMs: offset,
        type: 'auth.success',
        summary: `Accepted password for user '${user}' (decoy credential)`,
        severity: 'high',
        fields: { method: 'password', user, password: redact('x'), decoy: 'true' },
        redactedCount: 1,
        techniqueIds: ['T1078'],
      });
      offset += randInt(rng, 2_000, 8_000);
      const stage = randInt(rng, 4, 10);
      for (let i = 0; i < stage; i++) {
        let cmd: string;
        if (i < 2) cmd = pick(rng, sshCommandsBenign);
        else if (i < 5) cmd = pick(rng, sshCommandsRecon);
        else cmd = pick(rng, sshCommandsPostExploit).replace('{host}', chance(rng, 0.5) ? ctx.pickHost() : ctx.pickHostIp());
        const techniques: string[] = ['T1059', 'T1059.004'];
        if (/uname|proc\/cpuinfo|free -m/.test(cmd)) techniques.push('T1082');
        if (/passwd|mysql\.user|whoami/.test(cmd)) techniques.push('T1087');
        if (/shadow|authorized_keys|\.env/.test(cmd)) techniques.push('T1552', 'T1552.001');
        if (/wget|curl/.test(cmd)) techniques.push('T1105', 'T1071', 'T1071.001');
        if (/useradd/.test(cmd)) techniques.push('T1136');
        if (/authorized_keys">>/.test(cmd)) techniques.push('T1098');
        if (/rm -rf \/var\/log/.test(cmd)) techniques.push('T1070.006');
        if (/tar -czf/.test(cmd)) techniques.push('T1041');
        events.push({
          offsetMs: offset,
          type: 'command.attempt',
          summary: `Attempted command: ${cmd}`,
          severity: i < 2 ? 'low' : i < 5 ? 'medium' : 'critical',
          fields: { shell: 'bash', command: cmd, executed: 'false (evidence only)' },
          techniqueIds: Array.from(new Set(techniques)),
        });
        offset += randInt(rng, 2_000, 45_000);
      }
      if (chance(rng, 0.6)) {
        const host = chance(rng, 0.5) ? ctx.pickHost() : ctx.pickHostIp();
        const path = pick(rng, ['s.sh', 'bin/x86_64', 'crs.patch', 'a/libsys.so']);
        events.push({
          offsetMs: offset,
          type: 'file.download.attempt',
          summary: `Attempted payload fetch from http://${host}/${path}`,
          severity: 'critical',
          fields: { url: `http://${host}/${path}`, destination: '/tmp', executed: 'false (evidence only)' },
          techniqueIds: ['T1105'],
        });
      }
      return events;
    },
  },
  {
    key: 'mass-scanner',
    label: 'Network service scanning',
    protocols: ['ssh', 'http', 'ftp', 'mysql'],
    weight: 18,
    eventsRange: [1, 3],
    durationRange: [8_000, 180_000],
    confidenceRange: [0.88, 0.97],
    riskRange: [20, 45],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      let offset = randInt(rng, 100, 1_200);
      events.push({
        offsetMs: offset,
        type: 'handshake',
        summary: 'Protocol banner exchange (fingerprint probe)',
        severity: 'info',
        fields: { source: 'automated scan' },
        techniqueIds: ['T1595', 'T1595.001'],
      });
      if (chance(rng, 0.6)) {
        offset += randInt(rng, 500, 8_000);
        events.push({
          offsetMs: offset,
          type: 'scan.probe',
          summary: 'Service enumeration probe with no follow-up interaction',
          severity: 'low',
          fields: { userAgent: ctx.pickUserAgent() },
          techniqueIds: ['T1595', 'T1595.002'],
        });
      }
      return events;
    },
  },
  {
    key: 'web-prober',
    label: 'Web application probing',
    protocols: ['http'],
    weight: 16,
    eventsRange: [4, 18],
    durationRange: [20_000, 600_000],
    confidenceRange: [0.82, 0.94],
    riskRange: [40, 68],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      const n = randInt(rng, 4, 18);
      let offset = randInt(rng, 300, 3_000);
      for (let i = 0; i < n; i++) {
        const isBenign = chance(rng, 0.15);
        const path = isBenign ? pick(rng, httpPathsBenign) : pick(rng, httpPathsProbe);
        const sensitive = /\.env|\.git|shadow|phpinfo|heapdump|actuator/.test(path);
        events.push({
          offsetMs: offset,
          type: 'http.request',
          summary: `GET ${path} → ${sensitive ? 403 : pick(rng, [404, 200, 401])}`,
          severity: sensitive ? 'high' : isBenign ? 'info' : 'medium',
          fields: { method: 'GET', path, status: sensitive ? '403' : '404', userAgent: ctx.pickUserAgent() },
          techniqueIds: sensitive ? ['T1190', 'T1552.001'] : ['T1190', 'T1595.002'],
        });
        offset += randInt(rng, 200, 6_000);
      }
      if (chance(rng, 0.25)) {
        events.push({
          offsetMs: offset,
          type: 'scan.signatures',
          summary: `Requested ${randInt(rng, 8, 24)} known-vulnerable endpoint signatures`,
          severity: 'medium',
          fields: { classification: 'automated vulnerability scan' },
          techniqueIds: ['T1595.002'],
        });
      }
      return events;
    },
  },
  {
    key: 'sqli-actor',
    label: 'SQL injection attempts',
    protocols: ['http'],
    weight: 5,
    eventsRange: [3, 10],
    durationRange: [30_000, 300_000],
    confidenceRange: [0.84, 0.95],
    riskRange: [70, 90],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      const n = randInt(rng, 3, 10);
      let offset = randInt(rng, 500, 4_000);
      for (let i = 0; i < n; i++) {
        const kind = chance(rng, 0.75) ? 'sqli' : chance(rng, 0.6) ? 'xss' : 'traversal';
        if (kind === 'sqli') {
          const pattern = pick(rng, sqliPatterns);
          const path = pick(rng, ['/products.php?id=1', '/item.php?id=42', '/api/v1/users?sort=id', '/search?q=book']);
          events.push({
            offsetMs: offset,
            type: 'sqli.attempt',
            summary: 'SQL injection pattern detected in query string',
            severity: 'high',
            fields: { path, pattern: `Pattern withheld — ${pattern.length} chars (inert, evidence only)`, encodedPattern: Buffer.from(pattern).toString('base64').slice(0, 24) + '…' },
            techniqueIds: ['T1190'],
          });
        } else if (kind === 'xss') {
          events.push({
            offsetMs: offset,
            type: 'xss.attempt',
            summary: 'Script injection pattern detected in request',
            severity: 'medium',
            fields: { path: pick(rng, ['/comment', '/search?q=', '/feedback']), pattern: 'Script payload withheld (inert, evidence only)' },
            techniqueIds: ['T1190'],
          });
        } else {
          const p = pick(rng, traversalPaths);
          events.push({
            offsetMs: offset,
            type: 'path.traversal.attempt',
            summary: `Path traversal pattern targeting ${p}`,
            severity: 'high',
            fields: { path: `/download?file=${p}`, technique: 'directory traversal' },
            techniqueIds: ['T1190', 'T1083'],
          });
        }
        offset += randInt(rng, 1_000, 15_000);
      }
      return events;
    },
  },
  {
    key: 'login-stuffer',
    label: 'Credential stuffing',
    protocols: ['http'],
    weight: 7,
    eventsRange: [12, 60],
    durationRange: [60_000, 900_000],
    confidenceRange: [0.8, 0.93],
    riskRange: [50, 78],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      const n = randInt(rng, 12, 60);
      const path = pick(rng, httpAuthPaths);
      let offset = randInt(rng, 300, 2_000);
      for (let i = 0; i < n; i++) {
        events.push({
          offsetMs: offset,
          type: 'auth.failure',
          summary: `Login form authentication failed (POST ${path})`,
          severity: 'medium',
          fields: { method: 'POST', path, user: userFromPool(rng), password: redact('x'), userAgent: ctx.pickUserAgent() },
          redactedCount: 1,
          techniqueIds: ['T1110', 'T1110.004'],
        });
        offset += randInt(rng, 100, 2_500);
      }
      return events;
    },
  },
  {
    key: 'ftp-anon',
    label: 'Anonymous FTP access',
    protocols: ['ftp'],
    weight: 6,
    eventsRange: [3, 9],
    durationRange: [15_000, 240_000],
    confidenceRange: [0.66, 0.85],
    riskRange: [30, 55],
    gen(rng) {
      const events: RawEvent[] = [];
      let offset = randInt(rng, 200, 1_500);
      events.push({
        offsetMs: offset,
        type: 'auth.anonymous',
        summary: 'ANONYMOUS login attempt against FTP service',
        severity: 'medium',
        fields: { user: 'anonymous', password: redact('guest@example.com'), method: 'anonymous' },
        redactedCount: 1,
        techniqueIds: ['T1078', 'T1078.001'],
      });
      offset += randInt(rng, 500, 4_000);
      const n = randInt(rng, 2, 7);
      for (let i = 0; i < n; i++) {
        const cmd = pick(rng, ftpCommands);
        const isUpload = cmd.startsWith('STOR');
        events.push({
          offsetMs: offset,
          type: isUpload ? 'file.upload.attempt' : 'ftp.command',
          summary: isUpload ? `Attempted file upload: ${cmd.slice(5)}` : `FTP command issued: ${cmd}`,
          severity: isUpload ? 'high' : cmd.startsWith('RETR') ? 'medium' : 'low',
          fields: { command: cmd, executed: 'false (evidence only)' },
          techniqueIds: isUpload ? ['T1505.003'] : cmd.startsWith('RETR') ? ['T1083'] : ['T1078.001'],
        });
        offset += randInt(rng, 800, 9_000);
      }
      return events;
    },
  },
  {
    key: 'ftp-credscan',
    label: 'FTP credential brute force',
    protocols: ['ftp'],
    weight: 4,
    eventsRange: [6, 30],
    durationRange: [30_000, 600_000],
    confidenceRange: [0.78, 0.92],
    riskRange: [45, 72],
    gen(rng) {
      const events: RawEvent[] = [];
      const n = randInt(rng, 6, 30);
      let offset = randInt(rng, 200, 2_000);
      for (let i = 0; i < n; i++) {
        events.push({
          offsetMs: offset,
          type: 'auth.failure',
          summary: `FTP authentication failed for user '${userFromPool(rng)}'`,
          severity: 'medium',
          fields: { user: userFromPool(rng), password: redact('x') },
          redactedCount: 1,
          techniqueIds: ['T1110', 'T1110.001'],
        });
        offset += randInt(rng, 200, 5_000);
      }
      return events;
    },
  },
  {
    key: 'mysql-recon',
    label: 'Database credential attacks',
    protocols: ['mysql'],
    weight: 7,
    eventsRange: [4, 26],
    durationRange: [20_000, 480_000],
    confidenceRange: [0.76, 0.92],
    riskRange: [48, 82],
    gen(rng) {
      const events: RawEvent[] = [];
      let offset = randInt(rng, 200, 1_800);
      events.push({
        offsetMs: offset,
        type: 'handshake',
        summary: 'MySQL client handshake initiated',
        severity: 'info',
        fields: { clientVersion: pick(rng, ['8.0.32', '8.0.36', '5.7.44']), authPlugin: 'caching_sha2_password' },
        techniqueIds: ['T1595'],
      });
      offset += randInt(rng, 400, 3_000);
      const n = randInt(rng, 3, 24);
      for (let i = 0; i < n; i++) {
        events.push({
          offsetMs: offset,
          type: 'auth.failure',
          summary: `MySQL authentication failed for user '${weightedUser(rng, mysqlUsers)}'`,
          severity: 'medium',
          fields: { user: weightedUser(rng, mysqlUsers), password: redact('x'), database: pick(rng, ['mysql', 'wordpress', 'shop', 'appdb']) },
          redactedCount: 1,
          techniqueIds: ['T1110', 'T1110.001'],
        });
        offset += randInt(rng, 300, 6_000);
      }
      if (chance(rng, 0.35)) {
        const user = weightedUser(rng, decoyAcceptUsers);
        events.push({
          offsetMs: offset,
          type: 'auth.success',
          summary: `MySQL authentication succeeded for user '${user}' (decoy credential)`,
          severity: 'high',
          fields: { user, password: redact('x'), decoy: 'true' },
          redactedCount: 1,
          techniqueIds: ['T1078'],
        });
        offset += randInt(rng, 1_000, 5_000);
        const qn = randInt(rng, 1, 3);
        for (let i = 0; i < qn; i++) {
          const q = pick(rng, mysqlQueriesSuspicious);
          const techniques = new Set<string>(['T1087']);
          if (/mysql\.user/.test(q)) techniques.add('T1552');
          if (/load_file/.test(q)) techniques.add('T1552.001');
          if (/CREATE USER|GRANT/.test(q)) techniques.add('T1136');
          events.push({
            offsetMs: offset,
            type: 'query.suspicious',
            summary: 'Sensitive query attempted against decoy database',
            severity: 'critical',
            fields: { query: q, executed: 'false (evidence only)' },
            techniqueIds: Array.from(techniques),
          });
          offset += randInt(rng, 1_000, 8_000);
        }
      }
      return events;
    },
  },
  {
    key: 'research-scanner',
    label: 'Known research scanner',
    protocols: ['ssh', 'http', 'ftp', 'mysql'],
    weight: 9,
    eventsRange: [1, 2],
    durationRange: [4_000, 60_000],
    confidenceRange: [0.97, 0.99],
    riskRange: [2, 12],
    gen(rng, ctx) {
      const events: RawEvent[] = [];
      events.push({
        offsetMs: randInt(rng, 50, 600),
        type: 'handshake',
        summary: 'Internet-wide research scan (documented crawler)',
        severity: 'info',
        fields: { userAgent: pick(rng, ['ZGrab/0.1.0', 'Masscan/1.3.2', 'CensysInspect/1.0.0']), classification: 'research' },
        techniqueIds: ['T1595'],
      });
      return events;
    },
  },
];

export const ACTOR_BY_KEY: Record<string, ActorProfile> = Object.fromEntries(ACTORS.map((a) => [a.key, a]));
