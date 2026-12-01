package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot/internal/model"
)

func (s *Store) UpdateSessionStatus(ctx context.Context, id, status string) (*model.Session, error) {
	tag, err := s.Pool.Exec(ctx, "UPDATE sessions SET investigation_status = $2 WHERE id = $1", id, status)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return s.GetSession(ctx, id)
}

func (s *Store) AddNote(ctx context.Context, sessionID, author, body string) (*model.Session, error) {
	if _, err := s.Pool.Exec(ctx,
		`INSERT INTO notes (id, session_id, author, created_at, body) VALUES ($1,$2,$3,$4,$5)`,
		s.NextNoteID(), sessionID, author, time.Now(), body); err != nil {
		return nil, err
	}
	return s.GetSession(ctx, sessionID)
}

func (s *Store) UpdateSensor(ctx context.Context, id string, body map[string]any) (*model.Sensor, error) {
	row := s.Pool.QueryRow(ctx,
		`SELECT id, name, protocol, segment, status, bind_address, version, uptime_seconds, uptime_pct, last_heartbeat, profile, created_at FROM sensors WHERE id = $1`, id)
	var sn model.Sensor
	var protocol, status string
	var profile model.ServiceProfile
	var hb, created time.Time
	if err := row.Scan(&sn.ID, &sn.Name, &protocol, &sn.Segment, &status, &sn.BindAddress, &sn.Version,
		&sn.UptimeSeconds, &sn.UptimePct, &hb, &profile, &created); err != nil {
		return nil, err
	}

	if p, ok := body["profile"].(map[string]any); ok {
		if v, ok := p["banner"].(string); ok && len(v) <= 120 {
			profile.Banner = v
		}
		if v, ok := p["osFingerprint"].(string); ok && len(v) <= 60 {
			profile.OsFingerprint = v
		}
		if v, ok := p["maxSessions"].(float64); ok {
			profile.MaxSessions = clampInt(int(v), 1, 256)
		}
		if v, ok := p["promptDelayMs"].(float64); ok {
			profile.PromptDelayMs = clampInt(int(v), 0, 10000)
		}
		if v, ok := p["decoyCredentials"].([]any); ok {
			creds := make([]string, 0, len(v))
			for _, c := range v {
				if cs, ok := c.(string); ok && len(creds) < 16 {
					creds = append(creds, cs)
				}
			}
			profile.DecoyCredentials = creds
		}
		if v, ok := p["enabled"].(bool); ok {
			profile.Enabled = v
		}
	}
	if v, ok := body["enabled"].(bool); ok {
		profile.Enabled = v
	}
	profileJSON, _ := json.Marshal(profile)
	tag, err := s.Pool.Exec(ctx, "UPDATE sensors SET profile = $2 WHERE id = $1", id, profileJSON)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	sensors, err := s.Sensors(ctx)
	if err != nil {
		return nil, err
	}
	for _, updated := range sensors {
		if updated.ID == id {
			return &updated, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
