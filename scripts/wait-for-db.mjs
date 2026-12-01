// Waits until the compose Postgres accepts connections, then exits.
import net from 'node:net';

const host = process.env.DB_HOST ?? 'localhost';
const port = Number(process.env.DB_PORT ?? 5437);

async function check() {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port, timeout: 800 });
    socket.on('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.on('error', () => resolve(false));
    socket.on('timeout', () => {
      socket.destroy();
      resolve(false);
    });
  });
}

for (let attempt = 0; attempt < 40; attempt++) {
  if (await check()) {
    console.log(`[dbcheck] postgres reachable at ${host}:${port}`);
    process.exit(0);
  }
  await new Promise((r) => setTimeout(r, 1000));
}
console.error(`[dbcheck] postgres not reachable at ${host}:${port} — run "npm run compose:up" first`);
process.exit(1);
