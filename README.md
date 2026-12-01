# Honeypot Network & Threat Intelligence Platform

A multi-protocol honeypot management and threat intelligence platform. Simulated
SSH, HTTP, FTP and MySQL sensors collect attacker interactions in an isolated
lab, map behavior to MITRE ATT&CK techniques, extract indicators, and visualize
everything through a real-time analyst dashboard.

> **Authorized use only.** Sensors must be deployed in an isolated lab network.
> The platform never executes captured commands or payloads — all interaction
> data is treated as untrusted and sanitized before storage and rendering.

## Status: Phase 2 — Go backend on PostgreSQL

Two interchangeable backends implement the **same REST + WebSocket contract**
(the dashboard works against either, switchable with one env var):

| Component      | Stack                                                        |
| -------------- | ------------------------------------------------------------ |
| `web/`         | React 18, TypeScript, Vite, Tailwind CSS, TanStack Query/Table, Recharts, Lucide |
| `server/`      | **Go 1.27**: stdlib HTTP API, pgx/PostgreSQL, gorilla WebSocket, optional Redis fan-out, live telemetry producer |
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
- **Phase 3** — Real sensors for the isolated lab (SSH/HTTP/FTP/MySQL listeners)
  with ingest-side sanitization and redaction.
- **Phase 4** — Production hardening: RBAC, retention enforcement, live IP
  reputation feeds, enrichment workers.

## Map data

The geographic distribution map uses simplified country polygons derived from
Natural Earth (public domain) via the `world.geo.json` dataset.
