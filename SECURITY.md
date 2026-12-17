# Security Policy

## Scope

HoneyGrid is a **defensive** honeypot and threat-intelligence platform. It is
designed for use only in environments you own or are explicitly authorized to
test:

- Sensor listeners must run on isolated lab networks with no route to
  production systems.
- Captured commands, files, and payloads are stored as inert, sanitized
  evidence and are **never executed** by any platform component.
- Credentials observed by sensors are redacted at the sensor edge before they
  leave the process, and re-redacted defensively on ingest.

Using these tools against systems you do not own or have written authorization
to test is illegal and outside the scope of this project.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.x     | ✅ current |

## Reporting a vulnerability

Please **do not** open a public issue for security-sensitive findings.

1. Email the repository owner through GitHub's private vulnerability reporting
   (Security tab → "Report a vulnerability") if enabled, or open a draft
   security advisory.
2. Include: affected component, reproduction steps, impact assessment, and any
   proof-of-concept (sanitized).
3. You should receive an acknowledgment within a few business days. We will
   coordinate a fix and disclosure timeline with you.

## Known design boundaries

- The synthetic telemetry generator is for demonstration and testing only —
  it produces fake attacker behavior profiles, not real exploitation tooling.
- Enrichment integrations (MaxMind GeoLite2, AbuseIPDB) require your own API
  keys, which must be provided via environment variables (`.env`, gitignored)
  and never committed.
- Default development credentials (`admin` / `honeypot-dev`, ingest token
  `dev-ingest-token`) are clearly labeled and **must be changed** before any
  deployment beyond a local lab: set `AUTH_USER`, `AUTH_PASSWORD`,
  `AUTH_SECRET`, and `INGEST_TOKEN`.
