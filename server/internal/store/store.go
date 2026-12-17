package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"honeypot/internal/engine"
	"honeypot/internal/model"
)

//go:embed schema.sql
var schemaSQL string

const timeLayout = "2006-01-02T15:04:05.000Z07:00"

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Now().UTC()
	}
	return t
}

func iso(t time.Time) string { return t.UTC().Format(timeLayout) }

type Store struct {
	Pool        *pgxpool.Pool
	evtCounter  atomic.Int64
	sessCounter atomic.Int64
	iocCounter  atomic.Int64
	audCounter  atomic.Int64
}

func Connect(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("pgxpool: %w", err)
	}
	// Retry the ping so a freshly initialized database (initdb can take ~15s)
	// doesn't crash the server on first boot.
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for {
		lastErr = pool.Ping(ctx)
		if lastErr == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ping: %w", lastErr)
		}
		time.Sleep(750 * time.Millisecond)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() { s.Pool.Close() }

/* ------------------------------------------------------------------ */
/* Seeding                                                             */
/* ------------------------------------------------------------------ */

func (s *Store) IsSeeded(ctx context.Context) (bool, error) {
	var n int
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM sensors").Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// Seed bulk-inserts a generated World. Idempotent at the call site (caller checks IsSeeded).
func (s *Store) Seed(ctx context.Context, w *engine.World) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Sensors
	for _, sn := range w.Sensors {
		profile, _ := json.Marshal(sn.Profile)
		created := parseTime(sn.CreatedAt)
		hb := parseTime(sn.LastHeartbeat)
		if _, err := tx.Exec(ctx,
			`INSERT INTO sensors (id,name,protocol,segment,status,bind_address,version,uptime_seconds,uptime_pct,last_heartbeat,profile,created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			sn.ID, sn.Name, sn.Protocol, sn.Segment, sn.Status, sn.BindAddress, sn.Version,
			sn.UptimeSeconds, sn.UptimePct, hb, profile, created); err != nil {
			return fmt.Errorf("sensor %s: %w", sn.ID, err)
		}
	}

	// Sources
	srcRows := make([][]any, 0, len(w.Sources))
	for _, src := range w.Sources {
		listings, _ := json.Marshal(src.Listings)
		protocols, _ := json.Marshal(src.Protocols)
		srcRows = append(srcRows, []any{
			src.IP, src.Geo.Country, src.Geo.CC, src.Geo.City, src.Geo.Lat, src.Geo.Lon,
			src.Geo.ASN, src.Geo.ISP, src.ReputationScore, listings,
			nullableTime(src.FirstSeen), nullableTime(src.LastSeen),
			src.TotalSessions, src.CriticalSessions, protocols, src.TopClassification,
		})
	}
	if len(srcRows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"sources"},
			[]string{"ip", "country", "country_code", "city", "latitude", "longitude", "asn", "isp", "reputation_score", "listings", "first_seen", "last_seen", "total_sessions", "critical_sessions", "protocols", "top_classification"},
			pgx.CopyFromRows(srcRows)); err != nil {
			return fmt.Errorf("copy sources: %w", err)
		}
	}

	// Sessions
	sessRows := make([][]any, 0, len(w.Sessions))
	for _, se := range w.Sessions {
		tech, _ := json.Marshal(se.TechniqueIDs)
		var ended *time.Time
		if se.EndedAt != nil {
			t := parseTime(*se.EndedAt)
			ended = &t
		}
		sessRows = append(sessRows, []any{
			se.ID, se.SensorID, se.Protocol, se.SourceIP, parseTime(se.StartedAt), ended,
			se.DurationMs, se.EventCount, se.Severity, se.Status, se.Classification,
			se.ClassificationConfidence, tech, se.InvestigationStatus, se.RiskScore,
		})
	}
	for i := 0; i < len(sessRows); i += 2000 {
		end := min(i+2000, len(sessRows))
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"sessions"},
			[]string{"id", "sensor_id", "protocol", "source_ip", "started_at", "ended_at", "duration_ms", "event_count", "severity", "status", "classification", "classification_confidence", "technique_ids", "investigation_status", "risk_score"},
			pgx.CopyFromRows(sessRows[i:end])); err != nil {
			return fmt.Errorf("copy sessions: %w", err)
		}
	}

	// Events
	evtRows := make([][]any, 0, len(w.Events))
	for _, e := range w.Events {
		fields, _ := json.Marshal(e.Detail.Fields)
		tech, _ := json.Marshal(e.TechniqueIDs)
		evtRows = append(evtRows, []any{
			e.ID, e.SessionID, e.SensorID, e.Protocol, parseTime(e.Timestamp), e.SourceIP,
			e.Type, e.Summary, e.Severity, fields, e.Detail.RedactedCount, tech,
		})
	}
	for i := 0; i < len(evtRows); i += 5000 {
		end := min(i+5000, len(evtRows))
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"events"},
			[]string{"id", "session_id", "sensor_id", "protocol", "ts", "source_ip", "type", "summary", "severity", "fields", "redacted_count", "technique_ids"},
			pgx.CopyFromRows(evtRows[i:end])); err != nil {
			return fmt.Errorf("copy events: %w", err)
		}
	}

	// Notes
	if len(w.Notes) > 0 {
		noteRows := make([][]any, 0, len(w.Notes))
		for _, n := range w.Notes {
			noteRows = append(noteRows, []any{n.ID, n.SessionID, n.Author, parseTime(n.CreatedAt), n.Body})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"notes"},
			[]string{"id", "session_id", "author", "created_at", "body"}, pgx.CopyFromRows(noteRows)); err != nil {
			return fmt.Errorf("copy notes: %w", err)
		}
	}

	// Indicators
	if len(w.Indicators) > 0 {
		iocRows := make([][]any, 0, len(w.Indicators))
		for _, i := range w.Indicators {
			sources, _ := json.Marshal(i.Sources)
			tech, _ := json.Marshal(i.RelatedTechniqueIDs)
			tags, _ := json.Marshal(i.Tags)
			iocRows = append(iocRows, []any{
				i.ID, i.Type, i.Value, i.Confidence, i.Severity, sources,
				parseTime(i.FirstSeen), parseTime(i.LastSeen), i.OccurrenceCount, tech, tags, i.Status,
			})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"indicators"},
			[]string{"id", "type", "value", "confidence", "severity", "sources", "first_seen", "last_seen", "occurrence_count", "related_technique_ids", "tags", "status"},
			pgx.CopyFromRows(iocRows)); err != nil {
			return fmt.Errorf("copy indicators: %w", err)
		}
	}

	// Audit logs
	if len(w.AuditLogs) > 0 {
		audRows := make([][]any, 0, len(w.AuditLogs))
		for _, a := range w.AuditLogs {
			audRows = append(audRows, []any{a.ID, parseTime(a.At), a.Actor, a.Action, a.Target, a.Detail, a.Outcome})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"audit_logs"},
			[]string{"id", "at", "actor", "action", "target", "detail", "outcome"}, pgx.CopyFromRows(audRows)); err != nil {
			return fmt.Errorf("copy audit: %w", err)
		}
	}

	// Settings + integrations
	if err := s.ensureDefaults(ctx, tx); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func nullableTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t := parseTime(s)
	return &t
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var defaultIntegrations = []model.Integration{
	{Key: "abuseipdb", Name: "AbuseIPDB", Category: "IP reputation", Description: "Confidence-of-abuse scoring and report counts for source addresses.", Status: "connected", KeyLast4: "8f2a", DocsURL: "https://www.abuseipdb.com/api"},
	{Key: "maxmind", Name: "MaxMind GeoIP2", Category: "Geolocation", Description: "Approximate geographic attribution and ASN/ISP metadata.", Status: "connected", KeyLast4: "b31d", DocsURL: "https://dev.maxmind.com/geoip/docs/web-services"},
	{Key: "virustotal", Name: "VirusTotal", Category: "File & URL analysis", Description: "Enrichment for captured file artifacts (hash lookups only, never submitted).", Status: "connected", KeyLast4: "e9c0", DocsURL: "https://docs.virustotal.com"},
	{Key: "misp", Name: "MISP", Category: "Threat intelligence platform", Description: "Push and pull IOCs with your threat sharing community.", Status: "disconnected", KeyLast4: "", DocsURL: "https://www.misp-project.org/documentation"},
	{Key: "slack", Name: "Slack", Category: "Notifications", Description: "Route high-severity detections to a SOC channel.", Status: "connected", KeyLast4: "1a4b", DocsURL: "https://api.slack.com/docs"},
	{Key: "pagerduty", Name: "PagerDuty", Category: "Alerting", Description: "Escalate critical findings to on-call rotations.", Status: "disconnected", KeyLast4: "", DocsURL: "https://developer.pagerduty.com"},
}

func defaultSettingsJSON() []byte {
	out, _ := json.Marshal(model.Settings{
		RetentionDays: 30, RetentionTotalGb: 25,
		RedactPasswords: true, SanitizeUserAgents: true, HashIpsInExports: false,
		LiveStreamEnabled: true, StreamMinIntervalMs: 900, StreamMaxIntervalMs: 3200,
		APITokenLast4: "7c2f",
	})
	return out
}

func (s *Store) ensureDefaults(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx,
		`INSERT INTO settings (id, data) VALUES (1, $1) ON CONFLICT (id) DO NOTHING`,
		defaultSettingsJSON()); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	for _, integ := range defaultIntegrations {
		if _, err := tx.Exec(ctx,
			`INSERT INTO integrations (key,name,category,description,status,key_last4,docs_url) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (key) DO NOTHING`,
			integ.Key, integ.Name, integ.Category, integ.Description, integ.Status, integ.KeyLast4, integ.DocsURL); err != nil {
			return fmt.Errorf("integration %s: %w", integ.Key, err)
		}
	}
	return nil
}

/* ------------------------------------------------------------------ */
/* Counters & boot helpers                                             */
/* ------------------------------------------------------------------ */

func maxNumericSuffix(ctx context.Context, pool *pgxpool.Pool, table, column, prefix string) int64 {
	var maxID *string
	q := fmt.Sprintf("SELECT max(%s) FROM %s WHERE %s LIKE $1", column, table, column)
	if err := pool.QueryRow(ctx, q, prefix+"%").Scan(&maxID); err != nil || maxID == nil {
		return 0
	}
	hex := strings.TrimPrefix(*maxID, prefix)
	v, err := strconv.ParseInt(hex, 16, 64)
	if err != nil {
		return 0
	}
	return v
}

// InitCounters resumes ID sequences after the seeded data.
func (s *Store) InitCounters(ctx context.Context) {
	s.evtCounter.Store(maxNumericSuffix(ctx, s.Pool, "events", "id", "EVT-"))
	s.sessCounter.Store(maxNumericSuffix(ctx, s.Pool, "sessions", "id", "SES-"))
	s.iocCounter.Store(maxNumericSuffix(ctx, s.Pool, "indicators", "id", "IOC-"))
}

func (s *Store) NextEventID() string { return fmt.Sprintf("EVT-%07X", s.evtCounter.Add(1)) }
func (s *Store) NextSessionID() string {
	return fmt.Sprintf("SES-%06X", s.sessCounter.Add(1))
}
func (s *Store) NextIndicatorID() string {
	return fmt.Sprintf("IOC-%06X", s.iocCounter.Add(1))
}
func (s *Store) NextAuditID() string {
	return fmt.Sprintf("AUD-%s-%06d", strconv.FormatInt(time.Now().UnixMilli(), 36), s.audCounter.Add(1))
}
func (s *Store) NextNoteID() string {
	return "NOTE-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// CloseOrphanedActiveSessions marks sessions left "active" by a previous run as closed.
func (s *Store) CloseOrphanedActiveSessions(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx,
		`UPDATE sessions SET status='closed', ended_at = COALESCE(ended_at, now()) WHERE status='active'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// InsertAudit records a mutation into the audit trail.
func (s *Store) InsertAudit(ctx context.Context, actor, action, target, detail string) {
	_, _ = s.Pool.Exec(ctx,
		`INSERT INTO audit_logs (id, at, actor, action, target, detail, outcome) VALUES ($1, now(), $2, $3, $4, $5, 'success')`,
		s.NextAuditID(), actor, action, target, detail)
}
