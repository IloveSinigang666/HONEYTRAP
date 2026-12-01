// Package ingest processes telemetry reported by real sensors: registration,
// session lifecycle, sanitization defense-in-depth, and ATT&CK mapping.
package ingest

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"

	"honeypot/internal/bus"
	"honeypot/internal/model"
	"honeypot/internal/store"
)

type SensorInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	Segment       string `json:"segment"`
	Bind          string `json:"bind"`
	Version       string `json:"version"`
	Banner        string `json:"banner"`
	OsFingerprint string `json:"osFingerprint"`
}

type BatchEvent struct {
	TS        string            `json:"ts"`
	Type      string            `json:"type"`
	Summary   string            `json:"summary"`
	Fields    map[string]string `json:"fields"`
	SessionID string            `json:"sessionId"`
	SourceIP  string            `json:"sourceIp"`
}

type BatchItem struct {
	Kind      string     `json:"kind"` // session-start | event | session-end
	SessionID string     `json:"sessionId"`
	TS        string     `json:"ts"`
	SourceIP  string     `json:"sourceIp"`
	Event     *BatchEvent `json:"event,omitempty"`
}

type Batch struct {
	Sensor SensorInfo `json:"sensor"`
	Items  []BatchItem `json:"items"`
}

type Processor struct {
	st       *store.Store
	bus      bus.Bus
	mu       sync.Mutex
	lastBind map[string]string // sensor id -> last reported bind (log only changes)
}

func New(st *store.Store, b bus.Bus) *Processor {
	return &Processor{st: st, bus: b, lastBind: map[string]string{}}
}

var validProtocols = map[string]bool{"ssh": true, "http": true, "ftp": true, "mysql": true}

// classify maps observed event types to a behavioral label and ATT&CK techniques.
func classify(eventType string) (model.Severity, []string) {
	switch {
	case strings.HasPrefix(eventType, "auth.failure"):
		return model.SeverityMedium, []string{"T1110", "T1110.001"}
	case eventType == "auth.anonymous":
		return model.SeverityMedium, []string{"T1078", "T1078.001"}
	case eventType == "auth.success":
		return model.SeverityHigh, []string{"T1078"}
	case eventType == "command.attempt":
		return model.SeverityHigh, []string{"T1059", "T1059.004"}
	case eventType == "file.download.attempt":
		return model.SeverityCritical, []string{"T1105", "T1071.001"}
	case eventType == "file.upload.attempt":
		return model.SeverityHigh, []string{"T1505.003"}
	case eventType == "sqli.attempt":
		return model.SeverityHigh, []string{"T1190"}
	case eventType == "path.traversal.attempt":
		return model.SeverityHigh, []string{"T1190", "T1083"}
	case eventType == "xss.attempt":
		return model.SeverityMedium, []string{"T1190"}
	case eventType == "http.request":
		return model.SeverityInfo, []string{"T1595.002"}
	case strings.HasPrefix(eventType, "ftp."):
		return model.SeverityLow, []string{"T1083"}
	case eventType == "query.suspicious":
		return model.SeverityCritical, []string{"T1087", "T1552"}
	case eventType == "handshake":
		return model.SeverityInfo, []string{"T1595"}
	default:
		return model.SeverityLow, []string{"T1595"}
	}
}

// defensiveRedact re-redacts anything that looks like a credential, even if a
// misbehaving sensor forwarded it — sensors are treated as untrusted.
func defensiveRedact(fields map[string]string) (map[string]string, int) {
	redacted := 0
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "credential") {
			if v != "[REDACTED]" {
				redacted++
			}
			out[k] = "[REDACTED]"
			continue
		}
		if len(v) > 2000 {
			v = v[:2000]
			redacted++
		}
		out[k] = v
	}
	if out == nil {
		out = map[string]string{}
	}
	return out, redacted
}

func (p *Processor) Heartbeat(ctx context.Context, info SensorInfo) error {
	if info.ID == "" || !validProtocols[info.Protocol] {
		return errInvalid
	}
	if info.Segment == "" {
		info.Segment = "live-sensors"
	}
	if info.Version == "" {
		info.Version = "sensor 0.1.0"
	}
	if err := p.st.EnsureSensor(ctx, info.ID, info.Name, info.Protocol, info.Segment, info.Bind, info.Version, info.Banner, info.OsFingerprint); err != nil {
		return err
	}
	p.mu.Lock()
	changed := p.lastBind[info.ID] != info.Bind
	p.lastBind[info.ID] = info.Bind
	p.mu.Unlock()
	if changed {
		log.Printf("[ingest] sensor %s (%s) online at %s", info.ID, info.Protocol, info.Bind)
	}
	return nil
}

var errInvalid = &ValidationError{"invalid sensor payload"}

type ValidationError struct{ msg string }

func (e *ValidationError) Error() string { return e.msg }

func (p *Processor) Events(ctx context.Context, batch Batch) (int, error) {
	if batch.Sensor.ID == "" || !validProtocols[batch.Sensor.Protocol] {
		return 0, errInvalid
	}
	if err := p.Heartbeat(ctx, batch.Sensor); err != nil {
		return 0, err
	}
	protocol := model.Protocol(batch.Sensor.Protocol)
	processed := 0

	for _, item := range batch.Items {
		switch item.Kind {
		case "session-start":
			if item.SessionID == "" || item.SourceIP == "" {
				continue
			}
			exists, err := p.st.LiveSessionExists(ctx, item.SessionID)
			if err != nil {
				return processed, err
			}
			if exists {
				continue
			}
			started := parseTS(item.TS)
			if err := p.st.UpsertUnknownSource(ctx, item.SourceIP, started); err != nil {
				return processed, err
			}
			session := model.Session{
				ID: item.SessionID, SensorID: batch.Sensor.ID, Protocol: protocol,
				SourceIP: item.SourceIP, StartedAt: iso(started),
				Severity: model.SeverityInfo, Classification: "Live sensor activity",
				ClassificationConfidence: 0.8, TechniqueIDs: []string{},
				InvestigationStatus: "new", RiskScore: 20,
			}
			if err := p.st.InsertLiveSessionRow(ctx, session); err != nil {
				return processed, err
			}
			processed++

		case "event":
			if item.Event == nil || item.SessionID == "" {
				continue
			}
			ev := item.Event
			sessionID := item.SessionID
			sourceIP := firstNonEmpty(ev.SourceIP, item.SourceIP)
			if sourceIP == "" {
				continue
			}
			exists, err := p.st.LiveSessionExists(ctx, sessionID)
			if err != nil {
				return processed, err
			}
			if !exists {
				// Tolerate missed session-start packets
				started := parseTSOrNow(item.TS)
				_ = p.st.UpsertUnknownSource(ctx, sourceIP, started)
				session := model.Session{
					ID: sessionID, SensorID: batch.Sensor.ID, Protocol: protocol,
					SourceIP: sourceIP, StartedAt: iso(started),
					Severity: model.SeverityInfo, Classification: "Live sensor activity",
					ClassificationConfidence: 0.8, TechniqueIDs: []string{},
					InvestigationStatus: "new", RiskScore: 20,
				}
				if err := p.st.InsertLiveSessionRow(ctx, session); err != nil {
					return processed, err
				}
			}
			fields, redacted := defensiveRedact(ev.Fields)
			sev, techniques := classify(ev.Type)
			event := model.SecurityEvent{
				ID:           p.st.NextEventID(),
				SessionID:    sessionID,
				SensorID:     batch.Sensor.ID,
				Protocol:     protocol,
				Timestamp:    iso(parseTSOrNow(ev.TS)),
				SourceIP:     sourceIP,
				Type:         ev.Type,
				Summary:      sanitizeSummary(ev.Summary),
				Severity:     sev,
				Detail:       model.SanitizedDetail{Fields: fields, RedactedCount: redacted},
				TechniqueIDs: techniques,
			}
			if err := p.st.InsertLiveEvent(ctx, event); err != nil {
				return processed, err
			}
			processed++
			if sev == model.SeverityCritical || sev == model.SeverityHigh {
				if msg, err := jsonMessage(event); err == nil {
					p.bus.Publish(msg)
				}
			}

		case "session-end":
			if item.SessionID == "" {
				continue
			}
			if err := p.st.CloseLiveSession(ctx, item.SessionID, parseTSOrNow(item.TS)); err != nil {
				return processed, err
			}
			processed++
		}
	}
	return processed, nil
}

func sanitizeSummary(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

func parseTS(s string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	return time.Now()
}

func parseTSOrNow(s string) time.Time { return parseTS(s) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }

func jsonMessage(event model.SecurityEvent) ([]byte, error) {
	session := &model.Session{ID: event.SessionID, Protocol: event.Protocol, SourceIP: event.SourceIP}
	msg := model.StreamMessage{Kind: "event", At: iso(time.Now()), Event: &event, Session: session}
	return json.Marshal(msg)
}
