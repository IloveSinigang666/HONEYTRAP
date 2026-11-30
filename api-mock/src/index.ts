/** api-mock entrypoint — synthetic honeypot telemetry over REST + WebSocket. */

import http from 'http';
import express from 'express';
import cors from 'cors';
import { generateHistory, HISTORY_SEED } from './generator/history';
import { LiveEngine } from './generator/live';
import { createRouter } from './routes';
import { setupStream } from './ws';

const PORT = Number(process.env.PORT ?? 4001);

console.log(`[api-mock] generating synthetic telemetry (seed ${HISTORY_SEED})…`);
const store = generateHistory(HISTORY_SEED, Date.now());

const app = express();
app.use(cors());
app.use(express.json());
app.use('/api', createRouter(store));

const server = http.createServer(app);
setupStream(server, store, new LiveEngine(store, HISTORY_SEED));

server.listen(PORT, () => {
  console.log(`[api-mock] listening on http://localhost:${PORT}`);
  console.log(
    `[api-mock] ${store.sessions.length} sessions · ${store.events.length} events · ` +
    `${store.sources.size} sources · ${store.indicators.length} indicators · ${store.sensors.length} sensors`,
  );
});
