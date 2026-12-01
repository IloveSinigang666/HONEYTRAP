/** Live WebSocket bus with reconnect + a small event buffer. */

import { useEffect, useRef, useState } from 'react';
import type { SecurityEvent, StreamMessage } from '@honeypot/shared';
import { session } from '@/lib/session';

export type LiveStatus = 'connecting' | 'open' | 'closed';

type EventListener = (msg: StreamMessage) => void;
type StatusListener = (status: LiveStatus) => void;

class LiveBus {
  private ws: WebSocket | null = null;
  private listeners = new Set<EventListener>();
  private statusListeners = new Set<StatusListener>();
  private retry = 0;
  private timer: number | undefined;
  private started = false;
  statusValue: LiveStatus = 'connecting';

  start(): void {
    if (this.started) return;
    this.started = true;
    this.connect();
  }

  private connect(): void {
    this.setStatus('connecting');
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const token = session.token();
    const authQuery = token ? `?token=${encodeURIComponent(token)}` : '';
    try {
      const ws = new WebSocket(`${proto}://${location.host}/stream${authQuery}`);
      this.ws = ws;
      ws.onopen = () => {
        this.retry = 0;
        this.setStatus('open');
      };
      ws.onmessage = (e) => {
        try {
          const msg = JSON.parse(e.data as string) as StreamMessage;
          this.listeners.forEach((l) => l(msg));
        } catch {
          /* ignore malformed */
        }
      };
      ws.onclose = () => {
        this.setStatus('closed');
        this.scheduleReconnect();
      };
      ws.onerror = () => {
        ws.close();
      };
    } catch {
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    window.clearTimeout(this.timer);
    const delay = Math.min(15_000, 800 * 2 ** Math.min(this.retry, 4));
    this.retry++;
    this.timer = window.setTimeout(() => this.connect(), delay);
  }

  private setStatus(s: LiveStatus): void {
    this.statusValue = s;
    this.statusListeners.forEach((l) => l(s));
  }

  subscribe(l: EventListener): () => void {
    this.listeners.add(l);
    return () => {
      this.listeners.delete(l);
    };
  }

  onStatus(l: StatusListener): () => void {
    this.statusListeners.add(l);
    return () => {
      this.statusListeners.delete(l);
    };
  }
}

export const liveBus = new LiveBus();

/** Subscribe to live security events (newest first), capped at `buffer`. */
export function useLiveEvents(buffer = 120): { events: SecurityEvent[]; status: LiveStatus } {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [status, setStatus] = useState<LiveStatus>(liveBus.statusValue);
  const bufferRef = useRef(buffer);
  bufferRef.current = buffer;

  useEffect(() => {
    liveBus.start();
    const offEvent = liveBus.subscribe((msg) => {
      if (msg.kind === 'event' && msg.event) {
        setEvents((prev) => {
          const next = [msg.event as SecurityEvent, ...prev];
          if (next.length > bufferRef.current) next.length = bufferRef.current;
          return next;
        });
      }
    });
    const offStatus = liveBus.onStatus(setStatus);
    return () => {
      offEvent();
      offStatus();
    };
  }, []);

  return { events, status };
}

/** Initial backlog fetch + live prepend, for the Live Activity page. */
export function useLiveFeed(buffer = 150) {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loaded, setLoaded] = useState(false);
  const { status } = useLiveFeedInner(setEvents, setLoaded, buffer);
  return { events, status, loaded };
}

function useLiveFeedInner(
  setEvents: React.Dispatch<React.SetStateAction<SecurityEvent[]>>,
  setLoaded: (v: boolean) => void,
  buffer: number,
): { status: LiveStatus } {
  const [status, setStatus] = useState<LiveStatus>(liveBus.statusValue);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/stream/backlog')
      .then((r) => r.json())
      .then((data: { events: SecurityEvent[] }) => {
        if (!cancelled) {
          setEvents(data.events.slice().reverse());
          setLoaded(true);
        }
      })
      .catch(() => setLoaded(true));

    liveBus.start();
    const offEvent = liveBus.subscribe((msg) => {
      if (msg.kind === 'event' && msg.event) {
        setEvents((prev) => {
          if (prev.some((e) => e.id === msg.event?.id)) return prev;
          const next = [msg.event as SecurityEvent, ...prev];
          if (next.length > buffer) next.length = buffer;
          return next;
        });
      }
    });
    const offStatus = liveBus.onStatus(setStatus);
    return () => {
      cancelled = true;
      offEvent();
      offStatus();
    };
  }, [buffer, setEvents, setLoaded]);

  return { status };
}
