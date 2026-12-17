# Honeypot Network & Threat Intelligence Platform

A multi-protocol honeypot management and threat intelligence platform. Simulated
SSH, HTTP, FTP and MySQL sensors collect attacker interactions in an isolated
lab, map behavior to MITRE ATT&CK techniques, extract indicators, and visualize
everything through a real-time analyst dashboard.

> **Authorized use only.** Sensors must be deployed in an isolated lab network.
> The platform never executes captured commands or payloads — all interaction
> data is treated as untrusted and sanitized before storage and rendering.

## Status: Phase 4 — Production hardening

The platform now ships with the controls a real deployment needs:

- **Dashboard authentication** — bcrypt-hashed users in PostgreSQL, HMAC-signed
  12-hour session tokens, login rate limiting (10/min per IP), 401 handling and
  a login screen. Bootstrap account: `AUTH_USER` / `AUTH_PASSWORD`
  (default `admin` / `honeypot-dev` — change via env).
- **Retention enforcement** — a housekeeping loop purges events and closed
  sessions beyond the Settings → Data retention window and records each purge
  in the audit trail.
- **Source enrichment worker** — classifies private/loopback sources, and with
  a `MAXMIND_LICENSE_KEY` in `.env` downloads GeoLite2-City + GeoLite2-ASN
  (weekly refresh, read locally via a pure-Go mmdb reader) to attribute every
  public source with real country, city, ASN and ISP. With `ABUSEIPDB_API_KEY`
  the noisiest sources get real confidence-of-abuse scores and report counts
  (1/sec pacing, persistent 900/day quota guard for the free tier); external
  evidence blends into the reputation score and earns an `ABUSEIPDB` badge
  when significant. Behavioral scoring remains the fallback for everything else.
- **Real sensors** (Phase 3) with edge redaction, authenticated ingest, and
  heartbeat-based fleet health.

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

- Binds SSH :2222, HTTP :8082, FTP :2121, MySQL :3336 (flags to change/disable)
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
- ~~**Phase 4** — Hardening: auth, retention enforcement, enrichment workers, rate limiting~~ ✅
- ~~**Enrichment** — MaxMind GeoLite2 geo/ASN + AbuseIPDB reputation wiring~~ ✅
- **Next** — RBAC roles per page, SSO, Kubernetes manifests, dashboard
  code-splitting and test coverage.

## Map data

The geographic distribution map uses simplified country polygons derived from
Natural Earth (public domain) via the `world.geo.json` dataset.

## Third-party attributions

- **MITRE ATT&CK®** — this project maps observed behavior to ATT&CK tactics and
  techniques. ATT&CK is a registered trademark of The MITRE Corporation. The
  technique catalog is a curated subset paraphrased for this project; ATT&CK
  content is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  This project is not affiliated with or endorsed by MITRE.
- **MaxMind GeoLite2** — geolocation/ASN databases are downloaded at runtime
  using your own license key and are **not** redistributed with this project.
  Use is governed by the [GeoLite2 EULA](https://www.maxmind.com/en/accounts/current/geoip2-license).
- **AbuseIPDB** — reputation lookups use your own API key; use is governed by
  the [AbuseIPDB Terms of Service](https://www.abuseipdb.com/terms).
- **Natural Earth** — map polygons, public domain.

## License & disclaimer

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).

This software is provided "as is", without warranty of any kind. It is a
defensive security research tool: deploy sensors only on networks you own or
are explicitly authorized to monitor, and never against systems you lack
written permission to test. See [SECURITY.md](SECURITY.md) for the full policy.
