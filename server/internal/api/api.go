// Package api serves the REST + WebSocket contract the dashboard consumes.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"honeypot/internal/auth"
	"honeypot/internal/engine"
	"honeypot/internal/ingest"
	"honeypot/internal/model"
	"honeypot/internal/store"
	"honeypot/internal/ws"
)

type Server struct {
	st          *store.Store
	hub         *ws.Hub
	ingest      *ingest.Processor
	ingestToken string
	auth        *auth.Service
	loginLimiter *auth.RateLimiter
}

type ctxKey string

const userKey ctxKey = "user"

// Actor returns the authenticated username for audit attribution.
func Actor(r *http.Request) string {
	if u, ok := r.Context().Value(userKey).(auth.User); ok {
		return u.Username
	}
	return "system"
}

func New(st *store.Store, hub *ws.Hub, ing *ingest.Processor, ingestToken string, authSvc *auth.Service) http.Handler {
	s := &Server{st: st, hub: hub, ingest: ing, ingestToken: ingestToken,
		auth: authSvc, loginLimiter: auth.NewRateLimiter(10, time.Minute)}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/auth/login", s.handleLogin)

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/analytics", s.handleAnalytics)
	mux.HandleFunc("GET /api/geo", s.handleGeo)
	mux.HandleFunc("GET /api/sessions", s.handleSessions)
	mux.HandleFunc("GET /api/sessions/{id}", s.handleSessionDetail)
	mux.HandleFunc("PATCH /api/sessions/{id}", s.handleSessionPatch)
	mux.HandleFunc("POST /api/sessions/{id}/notes", s.handleSessionNote)
	mux.HandleFunc("GET /api/sensors", s.handleSensors)
	mux.HandleFunc("PATCH /api/sensors/{id}", s.handleSensorPatch)
	mux.HandleFunc("GET /api/sources", s.handleSources)
	mux.HandleFunc("GET /api/indicators", s.handleIndicators)
	mux.HandleFunc("POST /api/indicators", s.handleIndicatorCreate)
	mux.HandleFunc("PATCH /api/indicators/{id}", s.handleIndicatorPatch)
	mux.HandleFunc("GET /api/attack/catalog", s.handleAttackCatalog)
	mux.HandleFunc("GET /api/attack/matrix", s.handleAttackMatrix)
	mux.HandleFunc("GET /api/attack/layer", s.handleAttackLayer)
	mux.HandleFunc("GET /api/attack/techniques/{id}/sessions", s.handleTechniqueSessions)
	mux.HandleFunc("GET /api/reports", s.handleReports)
	mux.HandleFunc("POST /api/reports/generate", s.handleReportGenerate)
	mux.HandleFunc("GET /api/reports/{id}", s.handleReportGet)
	mux.HandleFunc("GET /api/export/report/{id}", s.handleReportExport)
	mux.HandleFunc("GET /api/export/indicators.csv", s.handleIndicatorsCSV)
	mux.HandleFunc("GET /api/export/indicators.stix", s.handleIndicatorSTIX)
	mux.HandleFunc("GET /api/export/events.csv", s.handleEventsCSV)
	mux.HandleFunc("GET /api/audit-logs", s.handleAuditLogs)
	mux.HandleFunc("GET /api/settings", s.handleSettingsGet)
	mux.HandleFunc("PATCH /api/settings", s.handleSettingsPatch)
	mux.HandleFunc("GET /api/integrations", s.handleIntegrations)
	mux.HandleFunc("PATCH /api/integrations/{key}", s.handleIntegrationPatch)
	mux.HandleFunc("GET /api/search", s.handleSearch)
	mux.HandleFunc("GET /api/notifications", s.handleNotifications)
	mux.HandleFunc("GET /api/stream/backlog", s.handleBacklog)
	mux.HandleFunc("GET /stream", s.handleStream)
	mux.Handle("POST /api/ingest/heartbeat", s.ingestAuth(http.HandlerFunc(s.handleIngestHeartbeat)))
	mux.Handle("POST /api/ingest/events", s.ingestAuth(http.HandlerFunc(s.handleIngestEvents)))

	return logMiddleware(cors(s.authGuard(mux)))
}

/** authGuard — dashboard API requires a session; login, health, ingest and the
 * WebSocket endpoint (which checks its own query token) are exempt. */
func (s *Server) authGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/api/auth/login" || path == "/api/health" || strings.HasPrefix(path, "/api/ingest/") {
			next.ServeHTTP(w, r)
			return
		}
		if path == "/stream" {
			if _, err := s.auth.Verify(q1(r, "token")); err != nil {
				writeErr(w, 401, "invalid stream token")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		user, err := s.auth.Verify(token)
		if err != nil {
			writeErr(w, 401, "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := strings.Split(r.RemoteAddr, ":")[0]
	if !s.loginLimiter.Allow(ip) {
		writeErr(w, 429, "too many login attempts — try again in a minute")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	user, err := s.auth.Authenticate(r.Context(), body.Username, body.Password)
	if err != nil {
		writeErr(w, 401, "invalid credentials")
		return
	}
	token, expires, err := s.auth.Issue(user)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), user.Username, "auth.login", "session", "dashboard sign-in from "+ip)
	writeJSON(w, 200, map[string]any{
		"token": token, "expiresAt": iso(expires),
		"user": map[string]string{"username": user.Username, "role": user.Role},
	})
}

/* ------------------------------ helpers ------------------------------ */

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[api] encode: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func isoNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00") }

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }

func q1(r *http.Request, name string) string { return r.URL.Query().Get(name) }

func qNum(r *http.Request, name string, def int64) int64 {
	v := q1(r, name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func rangeParams(r *http.Request) (string, time.Time, time.Time) {
	rk := q1(r, "range")
	switch rk {
	case "24h", "7d", "30d":
	default:
		rk = "24h"
	}
	to := time.Now()
	from := to.Add(-store.RangeDurations[rk])
	if fv, tv := q1(r, "from"), q1(r, "to"); fv != "" && tv != "" {
		f, err1 := strconv.ParseInt(fv, 10, 64)
		t, err2 := strconv.ParseInt(tv, 10, 64)
		if err1 == nil && err2 == nil {
			from, to = time.UnixMilli(f), time.UnixMilli(t)
		}
	}
	return rk, from, to
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api") {
			log.Printf("[api] %s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}

/* ------------------------------ handlers ----------------------------- */

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	var sessions, events int64
	_ = s.st.Pool.QueryRow(r.Context(), "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)").Scan(&sessions, &events)
	writeJSON(w, 200, map[string]any{"status": "ok", "uptimeSec": int64(time.Since(startedAt).Seconds()), "sessions": sessions, "events": events})
}

var startedAt = time.Now()

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	rk, from, to := rangeParams(r)
	out, err := s.st.Overview(r.Context(), rk, from, to)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	rk, from, to := rangeParams(r)
	out, err := s.st.Analytics(r.Context(), rk, from, to)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleGeo(w http.ResponseWriter, r *http.Request) {
	_, from, to := rangeParams(r)
	limit := qNum(r, "limit", 60)
	rows, err := s.st.Pool.Query(r.Context(), `
		SELECT src.country_code, src.country, src.city, src.latitude, src.longitude, count(*)
		FROM events e JOIN sources src ON src.ip = e.source_ip
		WHERE e.ts BETWEEN $1 AND $2 GROUP BY 1,2,3,4,5 ORDER BY 6 DESC LIMIT $3`, from, to, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []model.GeoBucket{}
	for rows.Next() {
		var b model.GeoBucket
		if err := rows.Scan(&b.CountryCode, &b.Country, &b.City, &b.Latitude, &b.Longitude, &b.Count); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, b)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	_, from, to := rangeParams(r)
	f := store.SessionFilter{
		From: from, To: to,
		Q:             q1(r, "q"),
		Protocol:      q1(r, "protocol"),
		Severity:      q1(r, "severity"),
		Status:        q1(r, "status"),
		Investigation: q1(r, "investigation"),
		Sort:          q1(r, "sort"),
		Order:         q1(r, "order"),
		Page:          qNum(r, "page", 1),
		PageSize:      qNum(r, "pageSize", 20),
	}
	items, total, err := s.st.ListSessions(r.Context(), f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": f.Page, "pageSize": f.PageSize})
}

func (s *Server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.st.GetSessionDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "session not found")
		return
	}
	writeJSON(w, 200, detail)
}

func (s *Server) handleSessionPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InvestigationStatus string `json:"investigationStatus"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	valid := map[string]bool{"new": true, "triage": true, "investigating": true, "resolved": true, "ignored": true}
	if !valid[body.InvestigationStatus] {
		writeErr(w, 400, "invalid investigationStatus")
		return
	}
	session, err := s.st.UpdateSessionStatus(r.Context(), r.PathValue("id"), body.InvestigationStatus)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "session.status.changed", session.ID,
		"investigation status changed to "+body.InvestigationStatus)
	writeJSON(w, 200, session)
}

func (s *Server) handleSessionNote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Body) == "" {
		writeErr(w, 400, "body required")
		return
	}
	text := body.Body
	if len(text) > 2000 {
		text = text[:2000]
	}
	session, err := s.st.AddNote(r.Context(), r.PathValue("id"), "A. Reyes", text)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "session.note.added", session.ID,
		fmt.Sprintf("analyst note added (%d chars)", len(text)))
	writeJSON(w, 200, session)
}

func (s *Server) handleSensors(w http.ResponseWriter, r *http.Request) {
	sensors, err := s.st.Sensors(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sensors)
}

func (s *Server) handleSensorPatch(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	sensor, err := s.st.UpdateSensor(r.Context(), r.PathValue("id"), body)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "sensor.profile.updated", sensor.ID,
		fmt.Sprintf("profile updated (enabled: %v)", sensor.Profile.Enabled))
	writeJSON(w, 200, sensor)
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	f := store.ListFilter{
		Q: q1(r, "q"), Sort: q1(r, "sort"), Order: q1(r, "order"),
		Page: qNum(r, "page", 1), PageSize: qNum(r, "pageSize", 20),
	}
	items, total, err := s.st.Sources(r.Context(), f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": f.Page, "pageSize": f.PageSize})
}

func (s *Server) handleIndicators(w http.ResponseWriter, r *http.Request) {
	f := store.IndicatorFilter{
		Q: q1(r, "q"), Type: q1(r, "type"), Status: q1(r, "status"),
		MinConfidence: qNum(r, "minConfidence", 0),
		Sort:          q1(r, "sort"), Order: q1(r, "order"),
		Page:          qNum(r, "page", 1), PageSize: qNum(r, "pageSize", 20),
	}
	items, total, err := s.st.Indicators(r.Context(), f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": f.Page, "pageSize": f.PageSize})
}

func (s *Server) handleIndicatorCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type       string   `json:"type"`
		Value      string   `json:"value"`
		Confidence int64    `json:"confidence"`
		Severity   string   `json:"severity"`
		Tags       []string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	validTypes := map[string]bool{"ip": true, "domain": true, "url": true, "user-agent": true, "file-hash": true}
	if !validTypes[body.Type] || body.Value == "" {
		writeErr(w, 400, "type and value required")
		return
	}
	if body.Confidence < 0 || body.Confidence > 100 {
		body.Confidence = 60
	}
	if body.Severity == "" {
		body.Severity = "medium"
	}
	if body.Tags == nil {
		body.Tags = []string{}
	}
	ind := model.Indicator{
		ID: s.st.NextIndicatorID(), Type: model.IndicatorType(body.Type), Value: body.Value,
		Confidence: body.Confidence, Severity: model.Severity(body.Severity),
		Sources: []string{"analyst-created"}, OccurrenceCount: 0,
		RelatedTechniqueIDs: []string{}, Tags: body.Tags,
	}
	if err := s.st.CreateIndicator(r.Context(), ind); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "indicator.created", ind.Value, fmt.Sprintf("manual %s indicator created", ind.Type))
	writeJSON(w, 201, map[string]bool{"ok": true})
}

func (s *Server) handleIndicatorPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if body.Status != "active" && body.Status != "retired" && body.Status != "false-positive" {
		writeErr(w, 400, "invalid status")
		return
	}
	if err := s.st.UpdateIndicatorStatus(r.Context(), r.PathValue("id"), body.Status); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "indicator.updated", r.PathValue("id"), "status set to "+body.Status)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAttackCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"tactics": engine.Tactics, "techniques": engine.Techniques})
}

func (s *Server) handleAttackMatrix(w http.ResponseWriter, r *http.Request) {
	_, from, to := rangeParams(r)
	observations, err := s.st.TechniqueObservations(r.Context(), from, to, 1_000_000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	obsMap := map[string]model.TechniqueObservation{}
	for _, o := range observations {
		obsMap[o.TechniqueID] = o
	}
	writeJSON(w, 200, model.AttackMatrixPayload{
		Tactics: engine.Tactics, Techniques: engine.Techniques, Observations: obsMap,
		ObservedCount: len(obsMap), TotalTechniques: len(engine.Techniques),
	})
}

func (s *Server) handleAttackLayer(w http.ResponseWriter, r *http.Request) {
	_, from, to := rangeParams(r)
	observations, err := s.st.TechniqueObservations(r.Context(), from, to, 1_000_000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var maxCount int64 = 1
	for _, o := range observations {
		if o.Count > maxCount {
			maxCount = o.Count
		}
	}
	slug := map[string]string{
		"TA0043": "reconnaissance", "TA0001": "initial-access", "TA0002": "execution",
		"TA0003": "persistence", "TA0011": "command-and-control", "TA0006": "credential-access",
		"TA0007": "discovery", "TA0008": "lateral-movement", "TA0010": "exfiltration", "TA0040": "impact",
	}
	type layerTech struct {
		TechniqueID string `json:"techniqueID"`
		Tactic      string `json:"tactic"`
		Score       int    `json:"score"`
		Comment     string `json:"comment"`
	}
	techniques := []layerTech{}
	for _, o := range observations {
		for _, ta := range o.TacticIDs {
			score := (o.Count * 100) / maxCount
			if score < 1 {
				score = 1
			}
			techniques = append(techniques, layerTech{
				TechniqueID: o.TechniqueID, Tactic: slug[ta],
				Score:   int(score),
				Comment: fmt.Sprintf("%d observations · confidence %d%%", o.Count, o.Confidence),
			})
		}
	}
	writeJSON(w, 200, map[string]any{
		"name":        "Honeypot Network — observed techniques",
		"versions":    map[string]string{"attack": "15", "navigator": "5.1.0", "layer": "4.5"},
		"domain":      "enterprise-attack",
		"description": fmt.Sprintf("Techniques observed by the honeypot network (%s → %s). Scores are normalized observation counts from synthetic telemetry.", from.Format("2006-01-02"), to.Format("2006-01-02")),
		"filters":     map[string]any{"platforms": []string{"Linux", "Windows", "Network", "PRE"}},
		"layout":      map[string]string{"layout": "side"},
		"techniques":  techniques,
		"gradient": map[string]any{
			"colors":   []string{"#E8EEF5", "#B9CDE0", "#7FA0C0", "#4A7098", "#284C73"},
			"minValue": 0, "maxValue": 100,
		},
		"legendItems": []any{},
	})
}

func (s *Server) handleTechniqueSessions(w http.ResponseWriter, r *http.Request) {
	tid := r.PathValue("id")
	tech, ok := engine.TechniqueByID[tid]
	if !ok {
		writeErr(w, 404, "technique not found")
		return
	}
	_, from, to := rangeParams(r)
	limit := min64(qNum(r, "limit", 8), 20)
	sessions, _, err := s.st.ListSessions(r.Context(), store.SessionFilter{From: from, To: to, Page: 1, PageSize: 1_000_000})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	filtered := []model.Session{}
	for _, se := range sessions {
		for _, t := range se.TechniqueIDs {
			if t == tid {
				filtered = append(filtered, se)
				break
			}
		}
	}
	if len(filtered) > int(limit) {
		filtered = filtered[:limit]
	}
	writeJSON(w, 200, map[string]any{"technique": tech, "sessions": filtered})
}

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	reports, err := s.st.Reports(r.Context(), q1(r, "type"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, reports)
}

func (s *Server) handleReportGenerate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type string `json:"type"`
		Date string `json:"date"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	typ := body.Type
	if typ != "weekly" {
		typ = "daily"
	}
	span := 24 * time.Hour
	if typ == "weekly" {
		span = 7 * 24 * time.Hour
	}
	var end time.Time
	if body.Date != "" {
		parsed, err := time.Parse("2006-01-02", body.Date)
		if err != nil {
			writeErr(w, 400, "invalid date")
			return
		}
		end = parsed.Add(span)
	} else {
		end = time.Now().Add(-24 * time.Hour)
	}
	if end.After(time.Now()) {
		end = time.Now()
	}
	from := end.Add(-span)
	report, err := s.st.BuildReport(r.Context(), from, end, typ)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.st.InsertReport(r.Context(), report); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), Actor(r), "report.generated", report.ID,
		fmt.Sprintf("%s report generated for %s", typ, report.PeriodStart[:10]))
	writeJSON(w, 201, report)
}

func (s *Server) handleReportGet(w http.ResponseWriter, r *http.Request) {
	report, err := s.st.GetReport(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if report == nil {
		writeErr(w, 404, "report not found")
		return
	}
	writeJSON(w, 200, report)
}
