/** Live engine: gradually emits pending events and opens new sessions in real time. */

import type { SecurityEvent, Session } from '@honeypot/shared';
import { chance, mulberry32, pick, Rng, randInt, weightedPick } from '../rng';
import { ACTORS } from './actors';
import { createSessionRecord, emitEvent, registerSession } from './history';
import { Store } from '../store';

const HOUR = 3_600_000;

export interface TickResult {
  type: 'event' | 'session-new' | 'session-close';
  event?: SecurityEvent;
  session?: Session;
}

export class LiveEngine {
  private rng: Rng;

  constructor(private store: Store, seed: number) {
    this.rng = mulberry32((seed ^ 0x9e3779b9) >>> 0);
  }

  /** Emit one step of live telemetry. Called on the stream scheduler. */
  tick(): TickResult | null {
    const store = this.store;
    const now = Date.now();

    // Close stale sessions (no pending events)
    for (const [id, pending] of store.pending) {
      if (pending.raw.length === 0) {
        store.pending.delete(id);
        const session = store.sessions.find((s) => s.id === id);
        if (session) {
          session.status = 'closed';
          session.endedAt = new Date(now).toISOString();
          return { type: 'session-close', session };
        }
      }
    }

    const actives = Array.from(store.pending.keys());
    if (actives.length === 0 || chance(this.rng, 0.3) || actives.length > 10) {
      return this.openSession();
    }

    const sessionId = pick(this.rng, actives);
    const pending = store.pending.get(sessionId);
    const session = store.sessions.find((s) => s.id === sessionId);
    if (!pending || !session) return null;

    const raw = pending.raw.shift();
    if (!raw) return null;
    const event = emitEvent(store, session, raw, now);
    session.durationMs = Math.max(session.durationMs, now - new Date(session.startedAt).getTime());
    return { type: 'event', event, session };
  }

  private openSession(): TickResult | null {
    const store = this.store;
    // Live mix: heavier on scanning/brute force, lighter on post-auth
    const actor = weightedPick(this.rng, ACTORS.map((a) => ({
      ...a,
      weight: a.key === 'ssh-postauth' ? 2 : a.key === 'research-scanner' ? 4 : a.weight,
    })));
    const now = Date.now();
    const built = createSessionRecord(store, this.rng, actor, now);
    built.session.status = 'active';
    built.session.endedAt = null;
    built.session.durationMs = 0;
    store.eventsBySession.set(built.session.id, []);

    const first = built.raw.shift();
    store.pending.set(built.session.id, { raw: built.raw, ctx: built.ctx });
    registerSession(store, built.session);
    if (!first) return { type: 'session-new', session: built.session };
    const event = emitEvent(store, built.session, first, now);
    return { type: 'session-new', event, session: built.session };
  }

  /** Seed a synthetic historical report range guard — keeps TS imports honest. */
  static clampHour(ms: number): number {
    return Math.floor(ms / HOUR) * HOUR;
  }
}

export function randomJitter(minMs: number, maxMs: number): number {
  const rng = mulberry32(randInt(mulberry32(Date.now() & 0xffffffff), 0, 0xffffffff));
  return randInt(rng, minMs, maxMs);
}
