package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot/internal/model"
)

/* ------------------------------------------------------------------ */
/* Live sensor registry                                                */
/* ------------------------------------------------------------------ */

// EnsureSensor upserts a live sensor's identity and refreshes its heartbeat.
func (s *Store) EnsureSensor(ctx context.Context, id, name, protocol, segment, bind, version, banner, osFingerprint string) error {
	profile := model.ServiceProfile{
		Banner: banner, OsFingerprint: osFingerprint,
		MaxSessions: 32, PromptDelayMs: 0,
		DecoyCredentials: []string{}, Enabled: true,
	}
	profileJSON, _ := json.Marshal(profile)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO sensors (id, name, protocol, segment, status, bind_address, version, uptime_seconds, uptime_pct, last_heartbeat, profile, created_at)
		VALUES ($1,$2,$3,$4,'online',$5,$6,0,100,now(),$7,now())
		ON CONFLICT (id) DO UPDATE SET
		  name = EXCLUDED.name,
		  bind_address = EXCLUDED.bind_address,
		  version = EXCLUDED.version,
		  last_heartbeat = now(),
		  status = 'online',
		  profile = EXCLUDED.profile`,
		id, name, protocol, segment, bind, version, profileJSON)
	return err
}

// MarkStaleSensors flags sensors without a heartbeat in the last 5 minutes.
// Seeded virtual sensors (hp-*) keep their scripted status.
func (s *Store) MarkStaleSensors(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE sensors SET status='offline'
		WHERE id LIKE 'live-%' AND status <> 'offline' AND last_heartbeat < now() - interval '5 minutes'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

/* ------------------------------------------------------------------ */
/* Live sessions & events                                              */
/* ------------------------------------------------------------------ */

func (s *Store) LiveSessionExists(ctx context.Context, id string) (bool, error) {
	var exists bool
	err := s.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = $1)", id).Scan(&exists)
	return exists, err
}

// InsertLiveSessionRow creates a session row reported by a real sensor.
func (s *Store) InsertLiveSessionRow(ctx context.Context, se model.Session) error {
	tech, _ := json.Marshal(se.TechniqueIDs)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO sessions (id, sensor_id, protocol, source_ip, started_at, ended_at, duration_ms, event_count, severity, status, classification, classification_confidence, technique_ids, investigation_status, risk_score)
		VALUES ($1,$2,$3,$4,$5,NULL,0,0,$6,'active',$7,$8,$9,'new',$10)`,
		se.ID, se.SensorID, se.Protocol, se.SourceIP, parseTime(se.StartedAt),
		se.Severity, se.Classification, se.ClassificationConfidence, tech, se.RiskScore)
	return err
}

// UpsertUnknownSource creates a minimal source record for an IP without geo data.
func (s *Store) UpsertUnknownSource(ctx context.Context, ip string, firstSeen time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO sources (ip, country, country_code, city, latitude, longitude, asn, isp, reputation_score, listings, first_seen, last_seen, total_sessions, critical_sessions, protocols, top_classification)
		VALUES ($1,'Unknown','--','Unknown',0,0,'','Unknown',50,'[]'::jsonb,$2,$2,0,0,'[]'::jsonb,'')
		ON CONFLICT (ip) DO UPDATE SET last_seen = EXCLUDED.last_seen`,
		ip, firstSeen)
	return err
}

// InsertLiveEvent appends a sensor-reported event and folds its severity,
// techniques and event count into the parent session row.
func (s *Store) InsertLiveEvent(ctx context.Context, e model.SecurityEvent) error {
	fields, _ := json.Marshal(e.Detail.Fields)
	tech, _ := json.Marshal(e.TechniqueIDs)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO events (id, session_id, sensor_id, protocol, ts, source_ip, type, summary, severity, fields, redacted_count, technique_ids)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.ID, e.SessionID, e.SensorID, e.Protocol, parseTime(e.Timestamp), e.SourceIP,
		e.Type, e.Summary, e.Severity, fields, e.Detail.RedactedCount, tech)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		UPDATE sessions SET
		  event_count = event_count + 1,
		  severity = CASE
		    WHEN $2::int > (CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)
		    THEN $3 ELSE severity END,
		  technique_ids = (
		    SELECT jsonb_agg(DISTINCT x) FROM jsonb_array_elements(technique_ids || $4::jsonb) x
		  ),
		  risk_score = LEAST(100, risk_score + $5)
		WHERE id = $1`,
		e.SessionID, model.SeverityRank[e.Severity], string(e.Severity), tech, riskBump(e.Severity))
	return err
}

func riskBump(sev model.Severity) int64 {
	switch sev {
	case model.SeverityCritical:
		return 12
	case model.SeverityHigh:
		return 8
	case model.SeverityMedium:
		return 4
	case model.SeverityLow:
		return 1
	default:
		return 0
	}
}

func (s *Store) CloseLiveSession(ctx context.Context, id string, endedAt time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE sessions SET status='closed', ended_at = $2,
		  duration_ms = GREATEST(0, EXTRACT(EPOCH FROM ($2 - started_at)) * 1000)::bigint
		WHERE id = $1`, id, endedAt)
	return err
}

// SetSensorEventCounter recomputes the sensor's rolling event count on demand
// (already covered by query subselects — kept for parity with seeded sensors).
var _ = pgx.ErrNoRows
