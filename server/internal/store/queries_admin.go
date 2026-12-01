package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot/internal/engine"
	"honeypot/internal/model"
)

/* ------------------------------------------------------------------ */
/* Sensors                                                             */
/* ------------------------------------------------------------------ */

func (s *Store) Sensors(ctx context.Context) ([]model.Sensor, error) {
	rows, err := s.Pool.Query(ctx, "SELECT "+sensorCols+" FROM sensors s ORDER BY s.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Sensor{}
	for rows.Next() {
		sn, err := s.scanSensor(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}

/* ------------------------------------------------------------------ */
/* Sources                                                             */
/* ------------------------------------------------------------------ */

type ListFilter struct {
	Q        string
	Sort     string
	Order    string
	Page     int64
	PageSize int64
}

func paging(f *ListFilter) (int64, int64) {
	page, size := f.Page, f.PageSize
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	return size, (page - 1) * size
}

func (s *Store) Sources(ctx context.Context, f ListFilter) ([]model.SourceIntel, int64, error) {
	where := "TRUE"
	args := []any{}
	if f.Q != "" {
		where = "(ip ILIKE $1 OR country ILIKE $1 OR isp ILIKE $1 OR asn ILIKE $1)"
		args = append(args, "%"+f.Q+"%")
	}
	var total int64
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM sources WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sortCol := map[string]string{
		"score": "reputation_score", "lastSeen": "last_seen", "firstSeen": "first_seen", "ip": "ip",
	}[f.Sort]
	if sortCol == "" {
		sortCol = "total_sessions"
	}
	order := "DESC"
	if f.Order == "asc" {
		order = "ASC"
	}
	size, offset := paging(&f)
	args = append(args, size, offset)
	rows, err := s.Pool.Query(ctx,
		fmt.Sprintf("SELECT %s FROM sources WHERE %s ORDER BY %s %s NULLS LAST LIMIT $%d OFFSET $%d",
			sourceCols, where, sortCol, order, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []model.SourceIntel{}
	for rows.Next() {
		si, err := scanSource(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, si)
	}
	return items, total, rows.Err()
}

/* ------------------------------------------------------------------ */
/* Indicators                                                          */
/* ------------------------------------------------------------------ */

type IndicatorFilter struct {
	Q             string
	Type          string
	Status        string
	MinConfidence int64
	Sort          string
	Order         string
	Page          int64
	PageSize      int64
}

func (s *Store) Indicators(ctx context.Context, f IndicatorFilter) ([]model.Indicator, int64, error) {
	conds := []string{"confidence >= $1"}
	args := []any{f.MinConfidence}
	if f.Q != "" {
		conds = append(conds, fmt.Sprintf("(value ILIKE $%d OR tags::text ILIKE $%d)", len(args)+1, len(args)+1))
		args = append(args, "%"+f.Q+"%")
	}
	if f.Type != "" && f.Type != "all" {
		conds = append(conds, fmt.Sprintf("type = $%d", len(args)+1))
		args = append(args, f.Type)
	}
	if f.Status != "" && f.Status != "all" {
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)+1))
		args = append(args, f.Status)
	}
	where := strings.Join(conds, " AND ")
	var total int64
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM indicators WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sortCol := map[string]string{
		"confidence": "confidence", "occurrenceCount": "occurrence_count", "firstSeen": "first_seen",
	}[f.Sort]
	if sortCol == "" {
		sortCol = "last_seen"
	}
	order := "DESC"
	if f.Order == "asc" {
		order = "ASC"
	}
	page := f.Page
	if page < 1 {
		page = 1
	}
	size := f.PageSize
	if size < 1 || size > 100 {
		size = 20
	}
	args = append(args, size, (page-1)*size)
	rows, err := s.Pool.Query(ctx,
		fmt.Sprintf("SELECT %s FROM indicators WHERE %s ORDER BY %s %s LIMIT $%d OFFSET $%d",
			indicatorCols, where, sortCol, order, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []model.Indicator{}
	for rows.Next() {
		ind, err := scanIndicator(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, ind)
	}
	return items, total, rows.Err()
}

func (s *Store) CreateIndicator(ctx context.Context, ind model.Indicator) error {
	sources, _ := json.Marshal(ind.Sources)
	tech, _ := json.Marshal(ind.RelatedTechniqueIDs)
	tags, _ := json.Marshal(ind.Tags)
	now := time.Now()
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO indicators (id, type, value, confidence, severity, sources, first_seen, last_seen, occurrence_count, related_technique_ids, tags, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$7,0,$8,$9,$10)`,
		ind.ID, ind.Type, ind.Value, ind.Confidence, ind.Severity, sources, now, tech, tags, "active")
	return err
}

func (s *Store) UpdateIndicatorStatus(ctx context.Context, id, status string) error {
	ct, err := s.Pool.Exec(ctx, "UPDATE indicators SET status = $2 WHERE id = $1", id, status)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

/* ------------------------------------------------------------------ */
/* Reports                                                             */
/* ------------------------------------------------------------------ */

func (s *Store) Reports(ctx context.Context, typ string) ([]model.Report, error) {
	q := "SELECT id, type, title, period_start, period_end, generated_at, blocks FROM reports"
	args := []any{}
	if typ != "" && typ != "all" {
		q += " WHERE type = $1"
		args = append(args, typ)
	}
	q += " ORDER BY generated_at DESC"
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Report{}
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanReport(row rowScanner) (model.Report, error) {
	var r model.Report
	var typ string
	var ps, pe, ga time.Time
	var blocks []byte
	if err := row.Scan(&r.ID, &typ, &r.Title, &ps, &pe, &ga, &blocks); err != nil {
		return r, err
	}
	r.Type, r.PeriodStart, r.PeriodEnd, r.GeneratedAt = typ, iso(ps), iso(pe), iso(ga)
	r.Blocks = []json.RawMessage{}
	if len(blocks) > 0 {
		_ = json.Unmarshal(blocks, &r.Blocks)
	}
	return r, nil
}

func (s *Store) GetReport(ctx context.Context, id string) (*model.Report, error) {
	row := s.Pool.QueryRow(ctx, "SELECT id, type, title, period_start, period_end, generated_at, blocks FROM reports WHERE id = $1", id)
	r, err := scanReport(row)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &r, nil
}

func (s *Store) InsertReport(ctx context.Context, r model.Report) error {
	blocks, _ := json.Marshal(r.Blocks)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO reports (id, type, title, period_start, period_end, generated_at, blocks)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		r.ID, r.Type, r.Title, parseTime(r.PeriodStart), parseTime(r.PeriodEnd), time.Now(), blocks)
	return err
}

// BuildReport compiles an activity summary from SQL aggregates.
func (s *Store) BuildReport(ctx context.Context, from, to time.Time, typ string) (model.Report, error) {
	r := model.Report{
		ID:          "RPT-" + strings.ToUpper(strconv.FormatInt(time.Now().UnixMilli(), 36)),
		Type:        typ,
		Title:       fmt.Sprintf("%s activity summary — %s", strings.ToUpper(typ[:1])+typ[1:], from.Format("2006-01-02")),
		PeriodStart: iso(from),
		PeriodEnd:   iso(to),
		GeneratedAt: iso(time.Now()),
		Blocks:      []json.RawMessage{},
	}

	var events, sources, sessions, critical, high int64
	if err := s.Pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM events WHERE ts BETWEEN $1 AND $2),
		       (SELECT count(DISTINCT source_ip) FROM events WHERE ts BETWEEN $1 AND $2),
		       (SELECT count(*) FROM sessions WHERE started_at BETWEEN $1 AND $2),
		       (SELECT count(*) FROM events WHERE ts BETWEEN $1 AND $2 AND severity='critical'),
		       (SELECT count(*) FROM events WHERE ts BETWEEN $1 AND $2 AND severity='high')`,
		from, to).Scan(&events, &sources, &sessions, &critical, &high); err != nil {
		return r, err
	}

	var dominant string
	var dominantN int64
	_ = s.Pool.QueryRow(ctx,
		`SELECT classification, count(*) FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 1`,
		from, to).Scan(&dominant, &dominantN)

	summary := fmt.Sprintf(
		"Between the reporting window start and end, the honeypot network observed %d interactions across %d sessions from %d unique source addresses. The most prevalent behavioral classification was \"%s\". %s",
		events, sessions, sources, dominant,
		ternary(critical > 0,
			fmt.Sprintf("%d critical-severity events require analyst review; all captured payloads remain inert evidence and were never executed.", critical),
			"No critical-severity events were observed in this window."))

	blocks := []map[string]any{
		{"kind": "kpi-row", "items": []map[string]string{
			{"label": "Interactions observed", "value": fmt.Sprintf("%d", events)},
			{"label": "Unique source IPs", "value": fmt.Sprintf("%d", sources)},
			{"label": "Sessions", "value": fmt.Sprintf("%d", sessions)},
			{"label": "Critical / high events", "value": fmt.Sprintf("%d / %d", critical, high)},
		}},
		{"kind": "paragraph", "title": "Executive summary", "text": summary},
	}

	// Top techniques
	techs, err := s.TechniqueObservations(ctx, from, to, 6)
	if err != nil {
		return r, err
	}
	rows := make([][]string, 0, len(techs))
	for _, t := range techs {
		rows = append(rows, []string{t.TechniqueID, t.Name, fmt.Sprintf("%d", t.Count), fmt.Sprintf("%d", t.SessionCount), fmt.Sprintf("%d%%", t.Confidence)})
	}
	blocks = append(blocks, map[string]any{
		"kind": "table", "title": "Most frequently observed MITRE ATT&CK techniques",
		"columns": []string{"Technique", "Name", "Observations", "Sessions", "Confidence"}, "rows": rows,
	})

	// Protocol activity
	protoRows, err := s.Pool.Query(ctx, `
		SELECT p.protocol, COALESCE(s.cnt,0), COALESCE(e.cnt,0), COALESCE(s.src,0) FROM
		(VALUES ('ssh',1),('http',2),('ftp',3),('mysql',4)) p(protocol, ord)
		LEFT JOIN (SELECT protocol, count(*) cnt, count(DISTINCT source_ip) src FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY protocol) s USING (protocol)
		LEFT JOIN (SELECT protocol, count(*) cnt FROM events WHERE ts BETWEEN $1 AND $2 GROUP BY protocol) e USING (protocol)
		ORDER BY p.ord`, from, to)
	if err != nil {
		return r, err
	}
	pRows := make([][]string, 0, 4)
	for protoRows.Next() {
		var protocol string
		var sess, evts, srcs int64
		if err := protoRows.Scan(&protocol, &sess, &evts, &srcs); err != nil {
			protoRows.Close()
			return r, err
		}
		pRows = append(pRows, []string{strings.ToUpper(protocol), fmt.Sprintf("%d", sess), fmt.Sprintf("%d", evts), fmt.Sprintf("%d", srcs)})
	}
	protoRows.Close()
	blocks = append(blocks, map[string]any{
		"kind": "table", "title": "Protocol activity",
		"columns": []string{"Protocol", "Sessions", "Events", "Unique sources"}, "rows": pRows,
	})

	// Sensor performance
	sRows, err := s.Pool.Query(ctx, "SELECT "+sensorCols+" FROM sensors s ORDER BY s.id")
	if err != nil {
		return r, err
	}
	sensorRows := [][]string{}
	for sRows.Next() {
		sn, err := s.scanSensor(ctx, sRows)
		if err != nil {
			sRows.Close()
			return r, err
		}
		sensorRows = append(sensorRows, []string{sn.Name, string(sn.Status), fmt.Sprintf("%.2f%%", sn.UptimePct), fmt.Sprintf("%d", sn.Events24h), sn.LastHeartbeat})
	}
	sRows.Close()
	blocks = append(blocks, map[string]any{
		"kind": "table", "title": "Sensor performance",
		"columns": []string{"Sensor", "Status", "Uptime", "Events (24h)", "Last heartbeat"}, "rows": sensorRows,
	})

	// Notable indicators
	iRows, err := s.Pool.Query(ctx,
		`SELECT `+indicatorCols+` FROM indicators WHERE status='active' AND severity IN ('critical','high') ORDER BY occurrence_count DESC LIMIT 5`)
	if err != nil {
		return r, err
	}
	items := []string{}
	for iRows.Next() {
		ind, err := scanIndicator(iRows)
		if err != nil {
			iRows.Close()
			return r, err
		}
		items = append(items, fmt.Sprintf("%s — %s, confidence %d%%, %d occurrences (%s)",
			ind.Value, ind.Type, ind.Confidence, ind.OccurrenceCount, strings.Join(ind.Tags, ", ")))
	}
	iRows.Close()
	blocks = append(blocks, map[string]any{"kind": "list", "title": "Notable indicators", "items": items})

	var retentionDays int64
	_ = s.Pool.QueryRow(ctx, `SELECT (data->>'retentionDays')::bigint FROM settings WHERE id=1`).Scan(&retentionDays)
	blocks = append(blocks, map[string]any{
		"kind": "paragraph", "title": "Threat intelligence summary",
		"text": fmt.Sprintf("IP reputation enrichment reflects observed session volume and listings on synthetic blocklists; geographic attribution is approximate and derived from source metadata, not proof of origin. Evidence captured in this window was sanitized at ingest with a %d-day retention window.", retentionDays),
	})

	for _, b := range blocks {
		raw, err := json.Marshal(b)
		if err != nil {
			return r, err
		}
		r.Blocks = append(r.Blocks, raw)
	}
	return r, nil
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

/* ------------------------------------------------------------------ */
/* Administration                                                      */
/* ------------------------------------------------------------------ */

func (s *Store) AuditLogs(ctx context.Context, q string, page, pageSize int64) ([]model.AuditLog, int64, error) {
	where := "TRUE"
	args := []any{}
	if q != "" {
		where = "(actor ILIKE $1 OR action ILIKE $1 OR target ILIKE $1 OR detail ILIKE $1)"
		args = append(args, "%"+q+"%")
	}
	var total int64
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM audit_logs WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	args = append(args, pageSize, (page-1)*pageSize)
	rows, err := s.Pool.Query(ctx,
		fmt.Sprintf("SELECT id, at, actor, action, target, detail, outcome FROM audit_logs WHERE %s ORDER BY at DESC LIMIT $%d OFFSET $%d",
			where, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.AuditLog{}
	for rows.Next() {
		var a model.AuditLog
		var at time.Time
		if err := rows.Scan(&a.ID, &at, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.Outcome); err != nil {
			return nil, 0, err
		}
		a.At = iso(at)
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// CurrentRetentionDays reads just the retention window (used at boot).
func (s *Store) CurrentRetentionDays(ctx context.Context) int64 {
	var days int64 = 30
	_ = s.Pool.QueryRow(ctx, `SELECT (data->>'retentionDays')::bigint FROM settings WHERE id = 1`).Scan(&days)
	return days
}

func (s *Store) Settings(ctx context.Context) (model.Settings, error) {
	var out model.Settings
	var data []byte
	if err := s.Pool.QueryRow(ctx, "SELECT data FROM settings WHERE id = 1").Scan(&data); err != nil {
		return out, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, err
	}
	var eventCount int64
	_ = s.Pool.QueryRow(ctx, "SELECT count(*) FROM events").Scan(&eventCount)
	out.RetentionUsedGb = float64(int(float64(eventCount)*0.000421*10)) / 10
	return out, nil
}

func (s *Store) UpdateSettings(ctx context.Context, patch map[string]any) (model.Settings, error) {
	current, err := s.Settings(ctx)
	if err != nil {
		return current, err
	}
	currentJSON, _ := json.Marshal(current)
	merged := map[string]any{}
	_ = json.Unmarshal(currentJSON, &merged)
	intFields := map[string]bool{
		"retentionDays": true, "retentionTotalGb": true,
		"streamMinIntervalMs": true, "streamMaxIntervalMs": true,
	}
	for k, v := range patch {
		if intFields[k] {
			switch n := v.(type) {
			case float64:
				v = int64(n)
			case int:
				v = int64(n)
			}
		}
		merged[k] = v
	}
	out, _ := json.Marshal(merged)
	_, err = s.Pool.Exec(ctx, "UPDATE settings SET data = $2 WHERE id = 1", out)
	if err != nil {
		return current, err
	}
	return s.Settings(ctx)
}

func (s *Store) Integrations(ctx context.Context) ([]model.Integration, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT key, name, category, description, status, key_last4, last_sync, docs_url FROM integrations ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Integration{}
	for rows.Next() {
		var i model.Integration
		var lastSync *time.Time
		if err := rows.Scan(&i.Key, &i.Name, &i.Category, &i.Description, &i.Status, &i.KeyLast4, &lastSync, &i.DocsURL); err != nil {
			return nil, err
		}
		if lastSync != nil {
			i.LastSync = iso(*lastSync)
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) UpdateIntegration(ctx context.Context, key, status string) (*model.Integration, error) {
	var lastSync *time.Time
	if status == "connected" {
		now := time.Now()
		lastSync = &now
	}
	ct, err := s.Pool.Exec(ctx,
		`UPDATE integrations SET status = $2, last_sync = $3,
		 key_last4 = CASE WHEN $2 = 'connected' AND key_last4 = '' THEN substr(md5(random()::text), 1, 4) ELSE key_last4 END
		 WHERE key = $1`, key, status, lastSync)
	if err != nil {
		return nil, err
	}
	if ct.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	rows, err := s.Pool.Query(ctx,
		`SELECT key, name, category, description, status, key_last4, last_sync, docs_url FROM integrations WHERE key = $1`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var i model.Integration
	for rows.Next() {
		if err := rows.Scan(&i.Key, &i.Name, &i.Category, &i.Description, &i.Status, &i.KeyLast4, &lastSync, &i.DocsURL); err != nil {
			return nil, err
		}
	}
	if lastSync != nil {
		i.LastSync = iso(*lastSync)
	}
	return &i, rows.Err()
}

/* ------------------------------------------------------------------ */
/* Search & notifications                                              */
/* ------------------------------------------------------------------ */

type SearchResults struct {
	Sessions   []map[string]any `json:"sessions"`
	Indicators []map[string]any `json:"indicators"`
	Techniques []map[string]any `json:"techniques"`
	Sensors    []map[string]any `json:"sensors"`
}

func (s *Store) Search(ctx context.Context, q string) (*SearchResults, error) {
	out := &SearchResults{
		Sessions: []map[string]any{}, Indicators: []map[string]any{},
		Techniques: []map[string]any{}, Sensors: []map[string]any{},
	}
	like := "%" + strings.ToLower(q) + "%"
	rows, err := s.Pool.Query(ctx, `
		SELECT id, source_ip, classification, severity, protocol FROM sessions
		WHERE lower(id) LIKE $1 OR lower(source_ip) LIKE $1 OR lower(classification) LIKE $1
		ORDER BY started_at DESC LIMIT 5`, like)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, ip, class, sev, proto string
		if err := rows.Scan(&id, &ip, &class, &sev, &proto); err != nil {
			rows.Close()
			return nil, err
		}
		out.Sessions = append(out.Sessions, map[string]any{
			"id": id, "sourceIp": ip, "classification": class, "severity": sev, "protocol": proto,
		})
	}
	rows.Close()

	iRows, err := s.Pool.Query(ctx,
		`SELECT id, value, type, severity FROM indicators WHERE value ILIKE $1 ORDER BY last_seen DESC LIMIT 5`, "%"+q+"%")
	if err != nil {
		return nil, err
	}
	for iRows.Next() {
		var id, value, typ, sev string
		if err := iRows.Scan(&id, &value, &typ, &sev); err != nil {
			iRows.Close()
			return nil, err
		}
		out.Indicators = append(out.Indicators, map[string]any{"id": id, "value": value, "type": typ, "severity": sev})
	}
	iRows.Close()

	lq := strings.ToLower(q)
	for _, t := range engine.Techniques {
		if len(out.Techniques) >= 5 {
			break
		}
		if strings.Contains(strings.ToLower(t.ID), lq) || strings.Contains(strings.ToLower(t.Name), lq) {
			out.Techniques = append(out.Techniques, map[string]any{"id": t.ID, "name": t.Name})
		}
	}

	snRows, err := s.Pool.Query(ctx,
		`SELECT id, name, protocol, status FROM sensors WHERE lower(name) LIKE $1 OR lower(id) LIKE $1 LIMIT 5`, like)
	if err != nil {
		return nil, err
	}
	for snRows.Next() {
		var id, name, proto, status string
		if err := snRows.Scan(&id, &name, &proto, &status); err != nil {
			snRows.Close()
			return nil, err
		}
		out.Sensors = append(out.Sensors, map[string]any{"id": id, "name": name, "protocol": proto, "status": status})
	}
	snRows.Close()
	return out, nil
}

func (s *Store) Notifications(ctx context.Context) ([]model.NotificationItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, summary, severity, ts, session_id, protocol FROM events
		WHERE severity IN ('high','critical') ORDER BY ts DESC LIMIT 8`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.NotificationItem{}
	for rows.Next() {
		var n model.NotificationItem
		var sev, proto string
		var at time.Time
		if err := rows.Scan(&n.ID, &n.Title, &sev, &at, &n.SessionID, &proto); err != nil {
			return nil, err
		}
		n.Severity, n.At, n.Protocol = model.Severity(sev), iso(at), model.Protocol(proto)
		if len(n.Title) > 90 {
			n.Title = n.Title[:87] + "…"
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) Backlog(ctx context.Context, limit int64) ([]model.SecurityEvent, error) {
	rows, err := s.Pool.Query(ctx,
		fmt.Sprintf("SELECT %s FROM events ORDER BY ts DESC LIMIT $1", eventCols), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SecurityEvent{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// reverse to chronological
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *Store) EventsForExport(ctx context.Context, from, to time.Time, limit int64) ([]model.SecurityEvent, error) {
	rows, err := s.Pool.Query(ctx,
		fmt.Sprintf("SELECT %s FROM events WHERE ts BETWEEN $1 AND $2 ORDER BY ts ASC LIMIT $3", eventCols), from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SecurityEvent{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

/* ------------------------------------------------------------------ */
/* Live producer helpers                                               */
/* ------------------------------------------------------------------ */

func (s *Store) UpsertSource(ctx context.Context, src *engine.SourceRow, severity model.Severity, classification string) error {
	listings, _ := json.Marshal(src.Listings)
	protocols, _ := json.Marshal(src.Protocols)
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO sources (ip, country, country_code, city, latitude, longitude, asn, isp, reputation_score, listings, first_seen, last_seen, total_sessions, critical_sessions, protocols, top_classification)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now(),now(),1,$11,$12,$13)
		ON CONFLICT (ip) DO UPDATE SET
		  total_sessions = sources.total_sessions + 1,
		  critical_sessions = sources.critical_sessions + $11,
		  last_seen = now(),
		  protocols = (SELECT jsonb_agg(DISTINCT x) FROM jsonb_array_elements(sources.protocols || $12) x),
		  top_classification = $13`,
		src.IP, src.Geo.Country, src.Geo.CC, src.Geo.City, src.Geo.Lat, src.Geo.Lon,
		src.Geo.ASN, src.Geo.ISP, src.ReputationScore, listings,
		boolToInt(severity == model.SeverityHigh || severity == model.SeverityCritical),
		protocols, classification); err != nil {
		return err
	}
	return nil
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (s *Store) InsertEvent(ctx context.Context, e model.SecurityEvent) error {
	fields, _ := json.Marshal(e.Detail.Fields)
	tech, _ := json.Marshal(e.TechniqueIDs)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO events (id, session_id, sensor_id, protocol, ts, source_ip, type, summary, severity, fields, redacted_count, technique_ids)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.ID, e.SessionID, e.SensorID, e.Protocol, parseTime(e.Timestamp), e.SourceIP,
		e.Type, e.Summary, e.Severity, fields, e.Detail.RedactedCount, tech)
	return err
}

func (s *Store) InsertLiveSession(ctx context.Context, se model.Session) error {
	tech, _ := json.Marshal(se.TechniqueIDs)
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO sessions (id, sensor_id, protocol, source_ip, started_at, ended_at, duration_ms, event_count, severity, status, classification, classification_confidence, technique_ids, investigation_status, risk_score)
		VALUES ($1,$2,$3,$4,$5,NULL,0,$6,$7,'active',$8,$9,$10,$11,$12)`,
		se.ID, se.SensorID, se.Protocol, se.SourceIP, parseTime(se.StartedAt), se.EventCount,
		se.Severity, se.Classification, se.ClassificationConfidence, tech, se.InvestigationStatus, se.RiskScore)
	return err
}

func (s *Store) TouchSession(ctx context.Context, id string, eventCount int64, durationMs int64) error {
	_, err := s.Pool.Exec(ctx,
		`UPDATE sessions SET event_count = $2, duration_ms = GREATEST(duration_ms, $3) WHERE id = $1`, id, eventCount, durationMs)
	return err
}

func (s *Store) CloseSession(ctx context.Context, id string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE sessions SET status='closed', ended_at = now() WHERE id = $1`, id)
	return err
}

func (s *Store) Stats(ctx context.Context) model.StreamStats {
	var st model.StreamStats
	_ = s.Pool.QueryRow(ctx,
		`SELECT (SELECT count(*) FROM sensors WHERE status='online' AND profile->>'enabled'='true'),
		        (SELECT count(*) FROM events),
		        (SELECT count(*) FROM sessions WHERE status='active')`).Scan(&st.SensorsOnline, &st.EventsTotal, &st.SessionsActive)
	return st
}
