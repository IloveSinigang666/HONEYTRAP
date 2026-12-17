# Honeypot Network & Threat Intelligence Platform

A multi-protocol honeypot platform: simulated SSH, HTTP, FTP and MySQL sensors
collect attacker interactions, map behavior to MITRE ATT&CK techniques, extract
indicators, and visualize everything through a real-time analyst dashboard.

![HoneyGrid overview dashboard](HoneyGrid.png)

> **Authorized use only.** Run sensors on isolated lab networks you own or are
> authorized to monitor. Captured commands and payloads are stored as inert,
> sanitized evidence, never executed.

## Features

- **Honeypot management:** SSH / HTTP / FTP / MySQL sensors with health,
  heartbeats and editable service profiles
- **Live activity:** real-time event stream over WebSocket
- **Session investigation:** sanitized timelines, source intelligence, analyst notes
- **Threat intelligence:** IP reputation (MaxMind + AbuseIPDB), IOC management,
  CSV + STIX 2.1 export
- **MITRE ATT&CK:** interactive matrix, technique frequency, Navigator layer export
- **Analytics & reporting:** trends, heatmaps, generated daily/weekly reports

## Quickstart

**Full stack** (Go backend + PostgreSQL + Redis + dashboard):

```bash
npm install
npm run dev:go
```

Dashboard: http://localhost:5173. Sign in with `admin` / `honeypot-dev`
(change via `AUTH_USER` / `AUTH_PASSWORD` in `.env`).

First boot seeds ~140k synthetic events; optional enrichment keys go in `.env`
(`MAXMIND_LICENSE_KEY`, `ABUSEIPDB_API_KEY`).

**Demo mode** (no Docker, TypeScript mock backend):

```bash
npm install
npm run dev
```

## Sensor

```bash
cd server
go run ./cmd/sensor
```

Listens on SSH :2222, HTTP :8082, FTP :2121, MySQL :3336 (localhost by default;
`-host 0.0.0.0` only on isolated lab networks). Sensors auto-register via
heartbeat and redact credentials before data leaves the process.

## Stack

Go backend (stdlib HTTP + pgx/PostgreSQL + gorilla WebSocket) · React/TypeScript
dashboard (Vite, Tailwind, TanStack, Recharts) · deployable sensor binaries ·
optional Redis fan-out.

## Attributions

- **MITRE ATT&CK®:** trademark of The MITRE Corporation; content licensed
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Not affiliated
  with or endorsed by MITRE.
- **MaxMind GeoLite2:** databases downloaded at runtime with your own key,
  not redistributed; see the [GeoLite2 EULA](https://www.maxmind.com/en/accounts/current/geoip2-license).
- **AbuseIPDB:** see [Terms of Service](https://www.abuseipdb.com/terms).
- **Natural Earth:** map polygons, public domain.

## License

[Apache License 2.0](LICENSE), provided "as is", without warranty of any kind.
See [SECURITY.md](SECURITY.md) for the security policy.
