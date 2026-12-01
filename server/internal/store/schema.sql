CREATE TABLE IF NOT EXISTS sensors (
  id text PRIMARY KEY,
  name text NOT NULL,
  protocol text NOT NULL,
  segment text NOT NULL,
  status text NOT NULL,
  bind_address text NOT NULL,
  version text NOT NULL,
  uptime_seconds bigint NOT NULL,
  uptime_pct double precision NOT NULL,
  last_heartbeat timestamptz NOT NULL,
  profile jsonb NOT NULL,
  created_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
  ip text PRIMARY KEY,
  country text NOT NULL,
  country_code text NOT NULL,
  city text NOT NULL,
  latitude double precision NOT NULL,
  longitude double precision NOT NULL,
  asn text NOT NULL,
  isp text NOT NULL,
  reputation_score int NOT NULL DEFAULT 0,
  listings jsonb NOT NULL DEFAULT '[]',
  first_seen timestamptz,
  last_seen timestamptz,
  total_sessions int NOT NULL DEFAULT 0,
  critical_sessions int NOT NULL DEFAULT 0,
  protocols jsonb NOT NULL DEFAULT '[]',
  top_classification text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
  id text PRIMARY KEY,
  sensor_id text NOT NULL REFERENCES sensors(id),
  protocol text NOT NULL,
  source_ip text NOT NULL,
  started_at timestamptz NOT NULL,
  ended_at timestamptz,
  duration_ms bigint NOT NULL,
  event_count int NOT NULL DEFAULT 0,
  severity text NOT NULL,
  status text NOT NULL,
  classification text NOT NULL,
  classification_confidence double precision NOT NULL,
  technique_ids jsonb NOT NULL,
  investigation_status text NOT NULL,
  risk_score int NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_started ON sessions (started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_source ON sessions (source_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_protocol ON sessions (protocol);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions (status);

CREATE TABLE IF NOT EXISTS events (
  id text PRIMARY KEY,
  session_id text NOT NULL,
  sensor_id text NOT NULL,
  protocol text NOT NULL,
  ts timestamptz NOT NULL,
  source_ip text NOT NULL,
  type text NOT NULL,
  summary text NOT NULL,
  severity text NOT NULL,
  fields jsonb NOT NULL,
  redacted_count int NOT NULL DEFAULT 0,
  technique_ids jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_session ON events (session_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON events (type);

CREATE TABLE IF NOT EXISTS notes (
  id text PRIMARY KEY,
  session_id text NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  author text NOT NULL,
  created_at timestamptz NOT NULL,
  body text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_session ON notes (session_id);

CREATE TABLE IF NOT EXISTS indicators (
  id text PRIMARY KEY,
  type text NOT NULL,
  value text NOT NULL,
  confidence int NOT NULL,
  severity text NOT NULL,
  sources jsonb NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  occurrence_count int NOT NULL DEFAULT 0,
  related_technique_ids jsonb NOT NULL DEFAULT '[]',
  tags jsonb NOT NULL DEFAULT '[]',
  status text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators (last_seen);

CREATE TABLE IF NOT EXISTS audit_logs (
  id text PRIMARY KEY,
  at timestamptz NOT NULL,
  actor text NOT NULL,
  action text NOT NULL,
  target text NOT NULL,
  detail text NOT NULL,
  outcome text NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
  id text PRIMARY KEY,
  type text NOT NULL,
  title text NOT NULL,
  period_start timestamptz NOT NULL,
  period_end timestamptz NOT NULL,
  generated_at timestamptz NOT NULL,
  blocks jsonb NOT NULL
);

ALTER TABLE sources ADD COLUMN IF NOT EXISTS abuse_score int;
ALTER TABLE sources ADD COLUMN IF NOT EXISTS abuse_reports int NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN IF NOT EXISTS abuse_checked_at timestamptz;

CREATE TABLE IF NOT EXISTS settings (
  id int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  data jsonb NOT NULL
);

CREATE TABLE IF NOT EXISTS integrations (
  key text PRIMARY KEY,
  name text NOT NULL,
  category text NOT NULL,
  description text NOT NULL,
  status text NOT NULL,
  key_last4 text NOT NULL DEFAULT '',
  last_sync timestamptz,
  docs_url text NOT NULL
);
