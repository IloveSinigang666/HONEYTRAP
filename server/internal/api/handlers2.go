package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"honeypot/internal/model"
	"honeypot/internal/store"
)

/* ------------------------------ exports ------------------------------ */

func csvEscape(v string) string {
	return "\"" + strings.ReplaceAll(v, "\"", "\"\"") + "\""
}

func toCSV(headers []string, rows [][]string) string {
	var b strings.Builder
	for i, h := range headers {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(csvEscape(h))
	}
	b.WriteString("\r\n")
	for _, row := range rows {
		for i, c := range row {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(csvEscape(c))
		}
		b.WriteString("\r\n")
	}
	return b.String()
}

func uuidFromSeed(seed string) string {
	var clean []rune
	for _, c := range seed {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			clean = append(clean, c|0x20)
			if len(clean) == 32 {
				break
			}
		}
	}
	for len(clean) < 32 {
		clean = append(clean, '0')
	}
	s := string(clean)
	return s[0:8] + "-4" + s[9:12] + "-8" + s[13:16] + "-" + s[16:20] + "-" + s[20:32]
}

func stixPattern(typ, value string) string {
	switch typ {
	case "ip":
		return fmt.Sprintf("[ipv4-addr:value = '%s']", value)
	case "domain":
		return fmt.Sprintf("[domain-name:value = '%s']", value)
	case "url":
		return fmt.Sprintf("[url:value = '%s']", value)
	case "file-hash":
		return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", strings.TrimPrefix(value, "sha256:"))
	default:
		return fmt.Sprintf("[x-honeypot-user-agent:value = '%s']", value)
	}
}

func (s *Server) handleIndicatorsCSV(w http.ResponseWriter, r *http.Request) {
	indicators, _, err := s.st.Indicators(r.Context(), store.IndicatorFilter{Page: 1, PageSize: 100})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rows := make([][]string, 0, len(indicators))
	for _, i := range indicators {
		rows = append(rows, []string{
			i.ID, string(i.Type), i.Value, fmt.Sprintf("%d", i.Confidence), string(i.Severity),
			string(i.Status), strings.Join(i.Sources, "; "), i.FirstSeen, i.LastSeen,
			fmt.Sprintf("%d", i.OccurrenceCount), strings.Join(i.Tags, "; "), strings.Join(i.RelatedTechniqueIDs, "; "),
		})
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\"indicators.csv\"")
	_, _ = w.Write([]byte(toCSV([]string{"id", "type", "value", "confidence", "severity", "status", "sources", "firstSeen", "lastSeen", "occurrences", "tags", "relatedTechniques"}, rows)))
}

func (s *Server) handleIndicatorSTIX(w http.ResponseWriter, r *http.Request) {
	indicators, _, err := s.st.Indicators(r.Context(), store.IndicatorFilter{Status: "active", Page: 1, PageSize: 100})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	now := isoNow()
	identityID := "identity--" + uuidFromSeed("honeypot-network")
	objects := []map[string]any{
		{
			"type": "identity", "spec_version": "2.1", "id": identityID,
			"name": "Honeypot Network (Go backend)", "identity_class": "system",
			"created": now, "modified": now,
		},
	}
	for _, i := range indicators {
		objects = append(objects, map[string]any{
			"type": "indicator", "spec_version": "2.1", "id": "indicator--" + uuidFromSeed(i.ID),
			"created": i.FirstSeen, "modified": i.LastSeen,
			"name":        fmt.Sprintf("%s — %.80s", i.Type, i.Value),
			"description": fmt.Sprintf("Observed %d times across honeypot sensors. Tags: %s. Related ATT&CK: %s.", i.OccurrenceCount, joinOr(i.Tags, ", ", "none"), joinOr(i.RelatedTechniqueIDs, ", ", "n/a")),
			"pattern":     stixPattern(string(i.Type), i.Value),
			"pattern_type": "stix",
			"valid_from":  i.FirstSeen,
			"labels":      []string{"malicious-activity"},
			"confidence":  i.Confidence,
			"x_honeypot_severity": i.Severity,
			"x_honeypot_tags":     i.Tags,
		})
	}
	w.Header().Set("Content-Type", "application/stix+json; version=2.1")
	w.Header().Set("Content-Disposition", "attachment; filename=\"indicators.stix.json\"")
	writeJSON(w, 200, map[string]any{"type": "bundle", "id": "bundle--" + uuidFromSeed("bundle"+now), "objects": objects})
}

func joinOr(items []string, sep, fallback string) string {
	if len(items) == 0 {
		return fallback
	}
	return strings.Join(items, sep)
}

func (s *Server) handleEventsCSV(w http.ResponseWriter, r *http.Request) {
	_, from, to := rangeParams(r)
	limit := min64(qNum(r, "limit", 5000), 20000)
	events, err := s.st.EventsForExport(r.Context(), from, to, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		rows = append(rows, []string{
			e.ID, e.Timestamp, string(e.Protocol), e.SensorID, e.SourceIP, e.Type,
			string(e.Severity), e.Summary, strings.Join(e.TechniqueIDs, "; "), fmt.Sprintf("%d", e.Detail.RedactedCount),
		})
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\"events.csv\"")
	_, _ = w.Write([]byte(toCSV([]string{"id", "timestamp", "protocol", "sensor", "sourceIp", "type", "severity", "summary", "techniques", "redactedFields"}, rows)))
}

func reportToMarkdown(r model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", r.Title)
	fmt.Fprintf(&b, "- **Type:** %s\n- **Period:** %s → %s\n- **Generated:** %s\n\n", r.Type, r.PeriodStart, r.PeriodEnd, r.GeneratedAt)
	for _, raw := range r.Blocks {
		var block map[string]any
		if err := json.Unmarshal(raw, &block); err != nil {
			continue
		}
		switch block["kind"] {
		case "kpi-row":
			b.WriteString("## Key metrics\n\n| Metric | Value |\n| --- | --- |\n")
			for _, item := range block["items"].([]any) {
				m := item.(map[string]any)
				fmt.Fprintf(&b, "| %s | %s |\n", m["label"], m["value"])
			}
			b.WriteString("\n")
		case "paragraph":
			fmt.Fprintf(&b, "## %s\n\n%s\n\n", block["title"], block["text"])
		case "table":
			fmt.Fprintf(&b, "## %s\n\n", block["title"])
			cols := block["columns"].([]any)
			fmt.Fprintf(&b, "| %s |\n", joinAny(cols, " | "))
			b.WriteString("|")
			for range cols {
				b.WriteString(" --- |")
			}
			b.WriteString("\n")
			for _, rowAny := range block["rows"].([]any) {
				cells := rowAny.([]any)
				fmt.Fprintf(&b, "| %s |\n", joinAny(cells, " | "))
			}
			b.WriteString("\n")
		case "list":
			fmt.Fprintf(&b, "## %s\n\n", block["title"])
			for _, item := range block["items"].([]any) {
				fmt.Fprintf(&b, "- %v\n", item)
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("\n---\nGenerated by the Honeypot Network backend on synthetic telemetry.\n")
	return b.String()
}

func joinAny(items []any, sep string) string {
	parts := make([]string, len(items))
	for i, v := range items {
		parts[i] = fmt.Sprint(v)
	}
	return strings.Join(parts, sep)
}

func (s *Server) handleReportExport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(r.PathValue("id"), ".md")
	report, err := s.st.GetReport(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if report == nil {
		writeErr(w, 404, "report not found")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.md\"", report.ID))
	_, _ = w.Write([]byte(reportToMarkdown(*report)))
}

/* ------------------------------ admin -------------------------------- */

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	items, total, err := s.st.AuditLogs(r.Context(), q1(r, "q"), qNum(r, "page", 1), qNum(r, "pageSize", 20))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	page := qNum(r, "page", 1)
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "pageSize": qNum(r, "pageSize", 20)})
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	settings, err := s.st.Settings(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, settings)
}

func (s *Server) handleSettingsPatch(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	settings, err := s.st.UpdateSettings(r.Context(), body)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), "A. Reyes", "settings.updated", "settings", "settings updated via dashboard")
	writeJSON(w, 200, settings)
}

func (s *Server) handleIntegrations(w http.ResponseWriter, r *http.Request) {
	integrations, err := s.st.Integrations(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, integrations)
}

func (s *Server) handleIntegrationPatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if body.Status != "connected" && body.Status != "disconnected" {
		writeErr(w, 400, "invalid status")
		return
	}
	integ, err := s.st.UpdateIntegration(r.Context(), r.PathValue("key"), body.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.st.InsertAudit(r.Context(), "A. Reyes", "integration.updated", integ.Name, "integration "+body.Status)
	writeJSON(w, 200, integ)
}

/* ------------------------ search & stream ---------------------------- */

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(q1(r, "q"))
	if len(q) < 2 {
		writeJSON(w, 200, map[string]any{"sessions": []any{}, "indicators": []any{}, "techniques": []any{}, "sensors": []any{}})
		return
	}
	results, err := s.st.Search(r.Context(), q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, results)
}

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	items, err := s.st.Notifications(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) handleBacklog(w http.ResponseWriter, r *http.Request) {
	events, err := s.st.Backlog(r.Context(), 40)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	stats := s.st.Stats(r.Context())
	hello, _ := json.Marshal(model.StreamMessage{Kind: "hello", At: isoNow(), Stats: &stats})
	s.hub.Handle(w, r, hello)
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
