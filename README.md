# Honeypot Network & Threat Intelligence Platform

A multi-protocol honeypot management and threat intelligence platform. Simulated
SSH, HTTP, FTP and MySQL sensors collect attacker interactions in an isolated
lab, map behavior to MITRE ATT&CK techniques, extract indicators, and visualize
everything through a real-time analyst dashboard.

> **Authorized use only.** Sensors must be deployed in an isolated lab network.
> The platform never executes captured commands or payloads — all interaction
> data is treated as untrusted and sanitized before storage and rendering.

## Status: Phase 3 — Real sensors

Real Go honeypot sensors now join the synthetic fleet: they listen on genuine
protocol implementations, capture live interactions, redact credentials at the
edge, and report to the manager's token-authenticated ingest API. Everything a
sensor captures shows up in the same dashboard — sessions, timelines, ATT&CK
mapping, live feed — next to the synthetic telemetry.

| Component      | Stack                                                        |
| -------------- | ------------------------------------------------------------ |
| `web/`         | React 18, TypeScript, Vite, Tailwind CSS, TanStack Query/Table, Recharts, Lucide |
| `server/`      | **Go 1.27**: stdlib HTTP API, pgx/PostgreSQL, gorilla WebSocket, ingest API, live producer, optional Redis fan-out |
| `server/cmd/sensor` | Deployable sensor: real SSH (x/crypto), HTTP, FTP and MySQL listeners |
| `api-mock/`    | Node 20, TypeScript, Express, `ws` — the Phase 1 mock, kept for zero-dependency demos |
| `packages/shared/` | Shared TypeScript domain types (single source of truth)  |

### Quickstart — mock backend (no Docker needed)

```bash
npm install
npm run dev
```

- Dashboard: http://localhost:5173 (if busy, Vite prints the port it took)
- Mock API: http://localhost:4001 (REST under `/api`, live stream at `/stream`)

### Quickstart — Go backend (PostgreSQL + Redis via Docker)

```bash
npm install
npm run compose:up   # starts honeypot-db (:5437) and honeypot-redis (:6379)
npm run dev:go       # Go server (:8088) + dashboard proxied to it
```

First boot generates 30 days of synthetic telemetry and bulk-loads it into
PostgreSQL (~140k events, seeded in a few seconds). All aggregation —
time-series buckets, ATT&CK technique observations, heatmaps, KPI deltas —
runs as SQL against pgx.

To run the dashboard against an already-running Go server:

```bash
# PowerShell
$env:API_TARGET = "http://localhost:8088"; $env:WS_TARGET = "ws://localhost:8088"; npm run dev -w web
```

Full containerized deployment (server + db + redis):

```bash
docker compose up --build
```

### Running a real sensor

```bash
cd server
go run ./cmd/sensor -manager http://localhost:8088 -token dev-ingest-token \
  -host 127.0.0.1 -id live-sensor-01 -name lab-sensor
```

- Binds SSH :2222, HTTP :8081, FTP :2121, MySQL :3336 (flags to change/disable)
- **Binds 127.0.0.1 by default.** `-host 0.0.0.0` is allowed but loudly warned —
  sensors belong on isolated lab networks only
- Passwords and auth blobs are redacted inside the sensor process; the manager
  re-redacts defensively on ingest (sensors are treated as untrusted)
- Captured commands/queries are stored as inert evidence, never executed
- Sensors auto-register via heartbeat and appear on the Honeypots page;
  silence for 5 minutes marks them offline
- Or containerized: `docker compose --profile sensors up`

Ingest API (for custom sensors):

```
POST /api/ingest/heartbeat   { sensor: { id, name, protocol, bind, banner } }
POST /api/ingest/events      { sensor: {...}, items: [ {kind: "session-start"|"event"|"session-end", ...} ] }
Authorization: Bearer <INGEST_TOKEN>
```

The manager maps event types to MITRE ATT&CK techniques and severities on
ingest (e.g. `auth.failure` → T1110, `sqli.attempt` → T1190) and folds session
severity/risk as events arrive.

Other scripts:

```bash
npm run build      # production build of the web app
npm run typecheck  # strict TypeScript check across all workspaces
npm run server     # run the Go server alone (needs compose:up first)
```

## Platform features

- **Honeypot management** — SSH / HTTP / FTP / MySQL sensors with health,
  heartbeats, uptime and editable service profiles (banners, fingerprints,
  decoy behavior).
- **Live activity** — real-time streaming event feed over WebSocket.
- **Session investigation** — three-panel workspace: session list, sanitized
  event timeline, and source intelligence / classification / analyst notes.
  Captured commands are displayed as inert, redacted evidence only.
- **Threat intelligence** — IP reputation, ASN/ISP metadata, approximate geo
  attribution, IOC management with confidence scoring, CSV + STIX 2.1 export.
- **MITRE ATT&CK** — behavior-to-technique mapping, interactive matrix,
  technique frequency, confidence levels, ATT&CK Navigator layer export.
- **Analytics & reporting** — activity trends, severity mix, hourly heatmap,
  source leaderboard, generated daily/weekly reports.

## Security posture

- Captured commands, files and payloads are never executed — evidence only.
- Passwords and secrets are redacted at ingest (`[REDACTED]`).
- Interaction logs are sanitized before rendering (React text escaping,
  no HTML injection surface).
- Data retention limits are configurable in Settings → Data retention.
- Observed evidence is always distinguished from inferred intelligence.

## Roadmap

- ~~**Phase 1** — Interactive frontend prototype on synthetic telemetry~~ ✅
- ~~**Phase 2** — Go backend: PostgreSQL persistence, live producer, Redis-ready fan-out~~ ✅
- ~~**Phase 3** — Real sensors: SSH/HTTP/FTP/MySQL listeners with ingest-side redaction~~ ✅
- **Phase 4** — Production hardening: RBAC, retention enforcement, live IP
  reputation feeds, enrichment workers, per-sensor geo enrichment.

## Map data

The geographic distribution map uses simplified country polygons derived from
Natural Earth (public domain) via the `world.geo.json` dataset.
