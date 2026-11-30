/** WebSocket live telemetry broadcast. */

import type { Server as HttpServer } from 'http';
import type { StreamMessage } from '@honeypot/shared';
import { WebSocketServer, WebSocket } from 'ws';
import { LiveEngine } from './generator/live';
import { Store } from './store';

export function setupStream(server: HttpServer, store: Store, live: LiveEngine): void {
  const wss = new WebSocketServer({ server, path: '/stream' });
  const clients = new Set<WebSocket>();

  wss.on('connection', (ws) => {
    clients.add(ws);
    const hello: StreamMessage = {
      kind: 'hello',
      at: new Date().toISOString(),
      stats: {
        sensorsOnline: store.sensors.filter((s) => s.status === 'online' && s.profile.enabled).length,
        eventsTotal: store.events.length,
        sessionsActive: store.sessions.filter((s) => s.status === 'active').length,
      },
    };
    ws.send(JSON.stringify(hello));
    ws.on('close', () => clients.delete(ws));
    ws.on('error', () => clients.delete(ws));
  });

  const broadcast = (msg: StreamMessage): void => {
    const payload = JSON.stringify(msg);
    for (const client of clients) {
      if (client.readyState === WebSocket.OPEN) client.send(payload);
    }
  };

  const schedule = (): void => {
    const { streamMinIntervalMs, streamMaxIntervalMs, liveStreamEnabled } = store.settings;
    const delay = streamMinIntervalMs + Math.random() * Math.max(0, streamMaxIntervalMs - streamMinIntervalMs);
    setTimeout(() => {
      if (liveStreamEnabled) {
        try {
          const result = live.tick();
          if (result) {
            const at = new Date().toISOString();
            if (result.type === 'session-new') {
              broadcast({ kind: 'session-new', at, session: result.session, stats: stats() });
              if (result.event) broadcast({ kind: 'event', at, event: result.event, session: result.session });
            } else if (result.type === 'event') {
              broadcast({ kind: 'event', at, event: result.event, session: result.session });
            } else {
              broadcast({ kind: 'session-close', at, session: result.session });
            }
          }
        } catch (err) {
          console.error('[api-mock] live tick error', err);
        }
      }
      schedule();
    }, delay);
  };

  const stats = () => ({
    sensorsOnline: store.sensors.filter((s) => s.status === 'online' && s.profile.enabled).length,
    eventsTotal: store.events.length,
    sessionsActive: store.sessions.filter((s) => s.status === 'active').length,
  });

  schedule();
  console.log('[api-mock] live stream scheduler started');
}
