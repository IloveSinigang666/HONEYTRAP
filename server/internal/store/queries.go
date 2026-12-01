package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"honeypot/internal/engine"
	"honeypot/internal/model"
)

// rowScanner is satisfied by both pgx.Row and pgx.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

/* ------------------------------------------------------------------ */
/* Row scanning helpers                                                */
/* ------------------------------------------------------------------ */

const sessionCols = `id, sensor_id, protocol, source_ip, started_at, ended_at, duration_ms, event_count, severity, status, classification, classification_confidence, technique_ids, investigation_status, risk_score`

func scanSession(row rowScanner) (model.Session, error) {
	var se model.Session
	var protocol, severity, status, inv string
	var started *time.Time
	var ended *time.Time
	var tech []string
	if err := row.Scan(&se.ID, &se.SensorID, &protocol, &se.SourceIP, &started, &ended, &se.DurationMs,
		&se.EventCount, &severity, &status, &se.Classification, &se.ClassificationConfidence, &tech, &inv, &se.RiskScore); err != nil {
		return se, err
	}
	se.Protocol, se.Severity, se.Status = model.Protocol(protocol), model.Severity(severity), status
	se.InvestigationStatus = model.InvestigationStatus(inv)
	if started != nil {
		se.StartedAt = iso(*started)
	}
	if ended != nil {
		e := iso(*ended)
		se.EndedAt = &e
	}
	if tech == nil {
		tech = []string{}
	}
	se.TechniqueIDs = tech
	se.AnalystNotes = []model.AnalystNote{}
	return se, nil
}

const eventCols = `id, session_id, sensor_id, protocol, ts, source_ip, type, summary, severity, fields, redacted_count, technique_ids`

func scanEvent(row rowScanner) (model.SecurityEvent, error) {
	var e model.SecurityEvent
	var protocol, severity string
	var ts time.Time
	var fields map[string]string
	var tech []string
	if err := row.Scan(&e.ID, &e.SessionID, &e.SensorID, &protocol, &ts, &e.SourceIP, &e.Type,
		&e.Summary, &severity, &fields, &e.Detail.RedactedCount, &tech); err != nil {
		return e, err
	}
	e.Protocol, e.Severity, e.Timestamp = model.Protocol(protocol), model.Severity(severity), iso(ts)
	if fields == nil {
		fields = map[string]string{}
	}
	if tech == nil {
		tech = []string{}
	}
	e.Detail.Fields, e.TechniqueIDs = fields, tech
	return e, nil
}

const sourceCols = `ip, country, country_code, city, latitude, longitude, asn, isp, reputation_score, listings, first_seen, last_seen, total_sessions, critical_sessions, protocols, top_classification`

func scanSource(row rowScanner) (model.SourceIntel, error) {
	var si model.SourceIntel
	var country, cc, city, asn, isp, topClass string
	var lat, lon float64
	var score int64
	var listings []string
	var protocols []model.Protocol
	var firstSeen, lastSeen *time.Time
	if err := row.Scan(&si.IP, &country, &cc, &city, &lat, &lon, &asn, &isp, &score, &listings,
		&firstSeen, &lastSeen, &si.TotalSessions, &si.CriticalSessions, &protocols, &topClass); err != nil {
		return si, err
	}
	si.Geo = model.GeoInfo{Country: country, CountryCode: cc, City: city, Latitude: lat, Longitude: lon, ASN: asn, ISP: isp}
	si.Reputation = model.SourceReputation{Score: score,
		FirstSeen: isoOrEmpty(firstSeen), LastSeen: isoOrEmpty(lastSeen)}
	if listings == nil {
		listings = []string{}
	}
	if protocols == nil {
		protocols = []model.Protocol{}
	}
	si.Reputation.Listings = listings
	si.Protocols = protocols
	si.TopClassification = topClass
	si.LastEventAt = si.Reputation.LastSeen
	return si, nil
}

func isoOrEmpty(t *time.Time) string {
	if t == nil {
		return ""
	}
	return iso(*t)
}

const indicatorCols = `id, type, value, confidence, severity, sources, first_seen, last_seen, occurrence_count, related_technique_ids, tags, status`

func scanIndicator(row rowScanner) (model.Indicator, error) {
	var ind model.Indicator
	var typ, severity, status string
	var sources, tech, tags []string
	var firstSeen, lastSeen time.Time
	if err := row.Scan(&ind.ID, &typ, &ind.Value, &ind.Confidence, &severity, &sources,
		&firstSeen, &lastSeen, &ind.OccurrenceCount, &tech, &tags, &status); err != nil {
		return ind, err
	}
	ind.Type, ind.Severity, ind.Status = model.IndicatorType(typ), model.Severity(severity), model.IndicatorStatus(status)
	ind.FirstSeen, ind.LastSeen = iso(firstSeen), iso(lastSeen)
	ind.Sources, ind.RelatedTechniqueIDs, ind.Tags = nonNil(sources), nonNil(tech), nonNil(tags)
	return ind, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Store) scanSensor(ctx context.Context, row rowScanner) (model.Sensor, error) {
	var sn model.Sensor
	var protocol, status string
	var profile model.ServiceProfile
	var hb, created time.Time
	var events24h int64
	if err := row.Scan(&sn.ID, &sn.Name, &protocol, &sn.Segment, &status, &sn.BindAddress, &sn.Version,
		&sn.UptimeSeconds, &sn.UptimePct, &hb, &profile, &created, &events24h); err != nil {
		return sn, err
	}
	sn.Protocol, sn.Status = model.Protocol(protocol), model.SensorStatus(status)
	sn.LastHeartbeat, sn.CreatedAt, sn.Events24h = iso(hb), iso(created), events24h
	sn.Profile = profile
	return sn, nil
}

const sensorCols = `s.id, s.name, s.protocol, s.segment, s.status, s.bind_address, s.version, s.uptime_seconds, s.uptime_pct, s.last_heartbeat, s.profile, s.created_at,
	(SELECT count(*) FROM events e WHERE e.sensor_id = s.id AND e.ts >= now() - interval '24 hours')`

/* ------------------------------------------------------------------ */
/* Sessions                                                            */
/* ------------------------------------------------------------------ */

type SessionFilter struct {
	From, To      time.Time
	Q             string
	Protocol      string
	Severity      string
	Status        string
	Investigation string
	Sort          string
	Order         string
	Page, PageSize int64
}

func (f *SessionFilter) where(args []any) (string, []any) {
	conds := []string{fmt.Sprintf("started_at BETWEEN $%d AND $%d", len(args)+1, len(args)+2)}
	args = append(args, f.From, f.To)
	if f.Q != "" {
		n := len(args) + 1
		conds = append(conds, fmt.Sprintf("(id::text ILIKE $%d OR source_ip ILIKE $%d OR classification ILIKE $%d OR sensor_id ILIKE $%d)", n, n, n, n))
		args = append(args, "%"+f.Q+"%")
	}
	for col, val := range map[string]string{
		"protocol": f.Protocol, "severity": f.Severity, "status": f.Status, "investigation_status": f.Investigation,
	} {
		if val != "" && val != "all" {
			conds = append(conds, fmt.Sprintf("%s = $%d", col, len(args)+1))
			args = append(args, val)
		}
	}
	return strings.Join(conds, " AND "), args
}

func (s *Store) ListSessions(ctx context.Context, f SessionFilter) ([]model.Session, int64, error) {
	where, args := f.where(nil)
	var total int64
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sortCol := map[string]string{"riskScore": "risk_score", "eventCount": "event_count"}[f.Sort]
	if sortCol == "" {
		sortCol = "started_at"
	}
	order := "DESC"
	if f.Order == "asc" {
		order = "ASC"
	}
	page, size := f.Page, f.PageSize
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	args = append(args, size, (page-1)*size)
	q := fmt.Sprintf("SELECT %s FROM sessions WHERE %s ORDER BY %s %s LIMIT $%d OFFSET $%d",
		sessionCols, where, sortCol, order, len(args)-1, len(args))
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := []model.Session{}
	for rows.Next() {
		se, err := scanSession(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, se)
	}
	return items, total, rows.Err()
}

func (s *Store) GetSession(ctx context.Context, id string) (*model.Session, error) {
	row := s.Pool.QueryRow(ctx, "SELECT "+sessionCols+" FROM sessions WHERE id = $1", id)
	se, err := scanSession(row)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &se, nil
}

func (s *Store) GetSessionDetail(ctx context.Context, id string) (*model.SessionDetail, error) {
	session, err := s.GetSession(ctx, id)
	if err != nil || session == nil {
		return nil, err
	}
	detail := &model.SessionDetail{Session: *session, Events: []model.SecurityEvent{}, RelatedIndicators: []model.Indicator{}}

	rows, err := s.Pool.Query(ctx, "SELECT "+eventCols+" FROM events WHERE session_id = $1 ORDER BY ts ASC", id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		detail.Events = append(detail.Events, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Notes
	noteRows, err := s.Pool.Query(ctx, "SELECT id, author, created_at, body FROM notes WHERE session_id = $1 ORDER BY created_at ASC", id)
	if err != nil {
		return nil, err
	}
	for noteRows.Next() {
		var n model.AnalystNote
		var at time.Time
		if err := noteRows.Scan(&n.ID, &n.Author, &at, &n.Body); err != nil {
			noteRows.Close()
			return nil, err
		}
		n.CreatedAt = iso(at)
		detail.Session.AnalystNotes = append(detail.Session.AnalystNotes, n)
	}
	noteRows.Close()

	// Source intel
	if detail.Session.SourceIP != "" {
		srcRow := s.Pool.QueryRow(ctx, "SELECT "+sourceCols+" FROM sources WHERE ip = $1", detail.Session.SourceIP)
		if src, err := scanSource(srcRow); err == nil {
			detail.Source = &src
		}
	}

	// Related indicators
	if len(detail.Session.TechniqueIDs) > 0 {
		iRows, err := s.Pool.Query(ctx,
			`SELECT `+indicatorCols+` FROM indicators
			 WHERE value = $1 OR (type <> 'ip' AND related_technique_ids ?| $2::text[])
			 ORDER BY (value = $1) DESC, last_seen DESC LIMIT 8`,
			detail.Session.SourceIP, detail.Session.TechniqueIDs)
		if err == nil {
			for iRows.Next() {
				ind, err := scanIndicator(iRows)
				if err != nil {
					iRows.Close()
					return nil, err
				}
				detail.RelatedIndicators = append(detail.RelatedIndicators, ind)
			}
			iRows.Close()
		}
	}
	return detail, nil
}

/* ------------------------------------------------------------------ */
/* Aggregations                                                        */
/* ------------------------------------------------------------------ */

func delta(cur, prev int64) model.KpiDelta {
	if prev == 0 {
		if cur == 0 {
			return model.KpiDelta{Direction: "flat", Value: 0}
		}
		return model.KpiDelta{Direction: "up", Value: 100}
	}
	pct := float64(cur-prev) / float64(prev) * 100
	pct = float64(int(pct*10)) / 10
	switch {
	case absF(pct) < 1:
		return model.KpiDelta{Direction: "flat", Value: absF(pct)}
	case pct > 0:
		return model.KpiDelta{Direction: "up", Value: pct}
	default:
		return model.KpiDelta{Direction: "down", Value: -pct}
	}
}

func absF(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

var RangeDurations = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func BucketFor(r string) time.Duration {
	if r == "24h" {
		return time.Hour
	}
	if r == "7d" {
		return 6 * time.Hour
	}
	return 24 * time.Hour
}

func IntervalFor(r string) string {
	if r == "24h" {
		return "1 hour"
	}
	if r == "7d" {
		return "6 hours"
	}
	return "1 day"
}

func BucketLabel(r string, t time.Time) string {
	switch r {
	case "24h":
		return t.Format("15:04")
	case "7d":
		return fmt.Sprintf("%d/%d %02d:00", t.Day(), int(t.Month()), t.Hour())
	default:
		return t.Format("Jan 2")
	}
}

func (s *Store) Overview(ctx context.Context, rangeKey string, from, to time.Time) (model.OverviewPayload, error) {
	span := RangeDurations[rangeKey]
	prevFrom, prevTo := from.Add(-span), from
	out := model.OverviewPayload{Range: rangeKey, GeneratedAt: iso(time.Now())}

	var k struct {
		ActiveSensors  int64
		CurEvents      int64
		CurSources     int64
		ActiveSessions int64
		ActiveInds     int64
		NewInds        int64
		PrevNewInds    int64
		CurTechs       int64
		PrevTechs      int64
		PrevEvents     int64
		PrevSources    int64
	}
	err := s.Pool.QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM sensors WHERE status='online' AND profile->>'enabled'='true'),
		 (SELECT count(*) FROM events WHERE ts BETWEEN $1 AND $2),
		 (SELECT count(DISTINCT source_ip) FROM events WHERE ts BETWEEN $1 AND $2),
		 (SELECT count(*) FROM sessions WHERE status='active'),
		 (SELECT count(*) FROM indicators WHERE status='active'),
		 (SELECT count(*) FROM indicators WHERE first_seen BETWEEN $1 AND $2),
		 (SELECT count(*) FROM indicators WHERE first_seen BETWEEN $3 AND $4),
		 (SELECT count(DISTINCT j.tech) FROM events e, jsonb_array_elements_text(e.technique_ids) j(tech) WHERE e.ts BETWEEN $1 AND $2),
		 (SELECT count(DISTINCT j.tech) FROM events e, jsonb_array_elements_text(e.technique_ids) j(tech) WHERE e.ts BETWEEN $3 AND $4),
		 (SELECT count(*) FROM events WHERE ts BETWEEN $3 AND $4),
		 (SELECT count(DISTINCT source_ip) FROM events WHERE ts BETWEEN $3 AND $4)
	`, from, to, prevFrom, prevTo).Scan(
		&k.ActiveSensors, &k.CurEvents, &k.CurSources, &k.ActiveSessions, &k.ActiveInds,
		&k.NewInds, &k.PrevNewInds, &k.CurTechs, &k.PrevTechs, &k.PrevEvents, &k.PrevSources)
	if err != nil {
		return out, err
	}
	out.Kpis = model.Kpis{
		ActiveSensors:      model.KpiValue{Value: k.ActiveSensors, Delta: delta(k.ActiveSensors, k.ActiveSensors)},
		TotalInteractions:  model.KpiValue{Value: k.CurEvents, Delta: delta(k.CurEvents, k.PrevEvents)},
		UniqueSources:      model.KpiValue{Value: k.CurSources, Delta: delta(k.CurSources, k.PrevSources)},
		ActiveSessions:     model.KpiValue{Value: k.ActiveSessions, Delta: model.KpiDelta{Direction: "flat", Value: 0}},
		Indicators:         model.KpiValue{Value: k.ActiveInds, Delta: delta(k.NewInds, k.PrevNewInds)},
		TechniquesObserved: model.KpiValue{Value: k.CurTechs, Delta: delta(k.CurTechs, k.PrevTechs)},
	}

	// Activity trend
	bucketStart := from.Truncate(BucketFor(rangeKey))
	byBucket := map[time.Time][2]int64{}
	rows, err := s.Pool.Query(ctx, `
		SELECT date_bin($3::interval, ts, $4::timestamptz) b, count(*), count(DISTINCT source_ip)
		FROM events WHERE ts BETWEEN $1 AND $2 GROUP BY b ORDER BY b`,
		from, to, IntervalFor(rangeKey), bucketStart)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var b time.Time
		var pair [2]int64
		if err := rows.Scan(&b, &pair[0], &pair[1]); err != nil {
			rows.Close()
			return out, err
		}
		byBucket[b] = pair
	}
	rows.Close()
	out.ActivityTrend = []model.TimeseriesPoint{}
	for t := bucketStart; !t.After(to); t = t.Add(BucketFor(rangeKey)) {
		pair := byBucket[t]
		out.ActivityTrend = append(out.ActivityTrend, model.TimeseriesPoint{
			Timestamp: iso(t), Label: BucketLabel(rangeKey, t),
			Interactions: pair[0], UniqueSources: pair[1],
		})
	}

	// Protocol distribution
	out.ProtocolDistribution = []model.ProtocolSlice{}
	pRows, err := s.Pool.Query(ctx, `
		SELECT protocol, count(*), count(DISTINCT source_ip) FROM events
		WHERE ts BETWEEN $1 AND $2 GROUP BY protocol`, from, to)
	if err != nil {
		return out, err
	}
	pd := map[model.Protocol]model.ProtocolSlice{}
	for pRows.Next() {
		var p string
		var slice model.ProtocolSlice
		if err := pRows.Scan(&p, &slice.Count, &slice.UniqueSources); err != nil {
			pRows.Close()
			return out, err
		}
		slice.Protocol = model.Protocol(p)
		pd[slice.Protocol] = slice
	}
	pRows.Close()
	for _, p := range []model.Protocol{"ssh", "http", "ftp", "mysql"} {
		slice, ok := pd[p]
		if !ok {
			slice = model.ProtocolSlice{Protocol: p}
		}
		out.ProtocolDistribution = append(out.ProtocolDistribution, slice)
	}

	// Geo
	gRows, err := s.Pool.Query(ctx, `
		SELECT src.country_code, src.country, src.city, src.latitude, src.longitude, count(*)
		FROM events e JOIN sources src ON src.ip = e.source_ip
		WHERE e.ts BETWEEN $1 AND $2
		GROUP BY 1,2,3,4,5 ORDER BY 6 DESC LIMIT 60`, from, to)
	if err != nil {
		return out, err
	}
	out.GeoDistribution = []model.GeoBucket{}
	for gRows.Next() {
		var b model.GeoBucket
		if err := gRows.Scan(&b.CountryCode, &b.Country, &b.City, &b.Latitude, &b.Longitude, &b.Count); err != nil {
			gRows.Close()
			return out, err
		}
		out.GeoDistribution = append(out.GeoDistribution, b)
	}
	gRows.Close()

	// Recent sessions
	rRows, err := s.Pool.Query(ctx, `
		SELECT se.id, se.started_at, se.source_ip, COALESCE(src.country_code, '--'), se.protocol, se.sensor_id,
		       se.classification, se.severity, se.investigation_status, se.risk_score
		FROM sessions se LEFT JOIN sources src ON src.ip = se.source_ip
		ORDER BY se.started_at DESC LIMIT 10`)
	if err != nil {
		return out, err
	}
	out.RecentSessions = []model.RecentSessionRow{}
	for rRows.Next() {
		var row model.RecentSessionRow
		var started time.Time
		var protocol, severity, inv string
		if err := rRows.Scan(&row.ID, &started, &row.SourceIP, &row.CountryCode, &protocol, &row.SensorID,
			&row.Classification, &severity, &inv, &row.RiskScore); err != nil {
			rRows.Close()
			return out, err
		}
		row.Timestamp, row.Protocol, row.Severity = iso(started), model.Protocol(protocol), model.Severity(severity)
		row.InvestigationStatus = model.InvestigationStatus(inv)
		out.RecentSessions = append(out.RecentSessions, row)
	}
	rRows.Close()

	// Sensor health
	out.SensorHealth = []model.SensorHealth{}
	sRows, err := s.Pool.Query(ctx, "SELECT "+sensorCols+" FROM sensors s ORDER BY s.id")
	if err != nil {
		return out, err
	}
	for sRows.Next() {
		sn, err := s.scanSensor(ctx, sRows)
		if err != nil {
			sRows.Close()
			return out, err
		}
		out.SensorHealth = append(out.SensorHealth, model.SensorHealth{
			SensorID: sn.ID, Name: sn.Name, Protocol: sn.Protocol, Status: sn.Status,
			UptimePct: sn.UptimePct, Events24h: sn.Events24h, LastHeartbeat: sn.LastHeartbeat, Segment: sn.Segment,
		})
	}
	sRows.Close()

	// Top techniques
	out.TopTechniques, err = s.TechniqueObservations(ctx, from, to, 8)
	return out, err
}

func (s *Store) TechniqueObservations(ctx context.Context, from, to time.Time, limit int64) ([]model.TechniqueObservation, error) {
	rows, err := s.Pool.Query(ctx, `
		WITH exp AS (
			SELECT e.session_id, e.ts, j.tech
			FROM events e, jsonb_array_elements_text(e.technique_ids) j(tech)
			WHERE e.ts BETWEEN $1 AND $2
		),
		agg AS (SELECT tech, count(*) cnt, count(DISTINCT session_id) sess, max(ts) last_obs FROM exp GROUP BY tech),
		conf AS (
			SELECT x.tech, avg(s.classification_confidence) c
			FROM (SELECT DISTINCT session_id, tech FROM exp) x
			JOIN sessions s ON s.id = x.session_id
			GROUP BY x.tech
		)
		SELECT a.tech, a.cnt, a.sess, a.last_obs, COALESCE(c.c, 0.6) FROM agg a
		LEFT JOIN conf c ON c.tech = a.tech
		ORDER BY a.cnt DESC LIMIT $3`, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.TechniqueObservation{}
	for rows.Next() {
		var o model.TechniqueObservation
		var techID string
		var lastObs time.Time
		var conf float64
		if err := rows.Scan(&techID, &o.Count, &o.SessionCount, &lastObs, &conf); err != nil {
			return nil, err
		}
		tech, ok := engine.TechniqueByID[techID]
		if !ok {
			continue
		}
		o.TechniqueID = techID
		o.Name = tech.Name
		o.TacticIDs = tech.TacticIDs
		o.Confidence = int64(conf * 100)
		o.LastObserved = iso(lastObs)
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) Analytics(ctx context.Context, rangeKey string, from, to time.Time) (model.AnalyticsPayload, error) {
	out := model.AnalyticsPayload{Range: rangeKey}
	bucket := BucketFor(rangeKey)
	interval := IntervalFor(rangeKey)
	bucketStart := from.Truncate(bucket)

	// Sessions by protocol
	sbp := map[time.Time]*model.SessionsByProtocolPoint{}
	rows, err := s.Pool.Query(ctx, `
		SELECT date_bin($3::interval, started_at, $4::timestamptz) b, protocol, count(*)
		FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY b, protocol`, from, to, interval, bucketStart)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var b time.Time
		var p string
		var cnt int64
		if err := rows.Scan(&b, &p, &cnt); err != nil {
			rows.Close()
			return out, err
		}
		pt := sbp[b]
		if pt == nil {
			pt = &model.SessionsByProtocolPoint{}
			sbp[b] = pt
		}
		switch model.Protocol(p) {
		case "ssh":
			pt.SSH = cnt
		case "http":
			pt.HTTP = cnt
		case "ftp":
			pt.FTP = cnt
		case "mysql":
			pt.MySQL = cnt
		}
	}
	rows.Close()
	out.SessionsByProtocol = []model.SessionsByProtocolPoint{}
	for t := bucketStart; !t.After(to); t = t.Add(bucket) {
		pt := sbp[t]
		if pt == nil {
			pt = &model.SessionsByProtocolPoint{}
		}
		pt.Timestamp, pt.Label = iso(t), BucketLabel(rangeKey, t)
		out.SessionsByProtocol = append(out.SessionsByProtocol, *pt)
	}

	// Severity mix
	sm := map[time.Time]*model.SeverityMixPoint{}
	rows, err = s.Pool.Query(ctx, `
		SELECT date_bin($3::interval, started_at, $4::timestamptz) b, severity, count(*)
		FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY b, severity`, from, to, interval, bucketStart)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var b time.Time
		var sev string
		var cnt int64
		if err := rows.Scan(&b, &sev, &cnt); err != nil {
			rows.Close()
			return out, err
		}
		pt := sm[b]
		if pt == nil {
			pt = &model.SeverityMixPoint{}
			sm[b] = pt
		}
		switch model.Severity(sev) {
		case "critical":
			pt.Critical = cnt
		case "high":
			pt.High = cnt
		case "medium":
			pt.Medium = cnt
		case "low":
			pt.Low = cnt
		case "info":
			pt.Info = cnt
		}
	}
	rows.Close()
	out.SeverityMix = []model.SeverityMixPoint{}
	for t := bucketStart; !t.After(to); t = t.Add(bucket) {
		pt := sm[t]
		if pt == nil {
			pt = &model.SeverityMixPoint{}
		}
		pt.Timestamp, pt.Label = iso(t), BucketLabel(rangeKey, t)
		out.SeverityMix = append(out.SeverityMix, *pt)
	}

	// Heatmap
	heat := map[[2]int]int64{}
	rows, err = s.Pool.Query(ctx, `
		SELECT EXTRACT(DOW FROM ts)::int, EXTRACT(HOUR FROM ts)::int, count(*)
		FROM events WHERE ts BETWEEN $1 AND $2 GROUP BY 1,2`, from, to)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var day, hour int
		var cnt int64
		if err := rows.Scan(&day, &hour, &cnt); err != nil {
			rows.Close()
			return out, err
		}
		heat[[2]int{day, hour}] = cnt
	}
	rows.Close()
	out.HourlyHeatmap = []model.HeatmapCell{}
	for d := 0; d < 7; d++ {
		for h := 0; h < 24; h++ {
			out.HourlyHeatmap = append(out.HourlyHeatmap, model.HeatmapCell{Day: d, Hour: h, Count: heat[[2]int{d, h}]})
		}
	}

	// Event types
	rows, err = s.Pool.Query(ctx, `
		SELECT type, count(*) cnt,
			count(*) FILTER (WHERE severity='critical') critical,
			count(*) FILTER (WHERE severity='high') high,
			count(*) FILTER (WHERE severity='medium') medium,
			count(*) FILTER (WHERE severity='low') low,
			count(*) FILTER (WHERE severity='info') info
		FROM events WHERE ts BETWEEN $1 AND $2 GROUP BY type ORDER BY cnt DESC LIMIT 10`, from, to)
	if err != nil {
		return out, err
	}
	out.EventTypes = []model.EventTypeCount{}
	for rows.Next() {
		var typ string
		var cnt, critical, high, medium, low, info int64
		if err := rows.Scan(&typ, &cnt, &critical, &high, &medium, &low, &info); err != nil {
			rows.Close()
			return out, err
		}
		sev := model.SeverityInfo
		for _, cand := range []struct {
			n string
			c int64
		}{{"critical", critical}, {"high", high}, {"medium", medium}, {"low", low}, {"info", info}} {
			if cand.c > 0 {
				sev = model.Severity(cand.n)
				break
			}
		}
		label := typ
		parts := strings.Split(typ, ".")
		for i, p := range parts {
			if p != "" {
				parts[i] = strings.ToUpper(p[:1]) + p[1:]
			}
		}
		label = strings.Join(parts, " · ")
		out.EventTypes = append(out.EventTypes, model.EventTypeCount{Type: typ, Label: label, Count: cnt, Severity: sev})
	}
	rows.Close()

	// Top countries
	rows, err = s.Pool.Query(ctx, `
		SELECT src.country, src.country_code, count(*)
		FROM events e JOIN sources src ON src.ip = e.source_ip
		WHERE e.ts BETWEEN $1 AND $2 GROUP BY 1,2 ORDER BY 3 DESC LIMIT 8`, from, to)
	if err != nil {
		return out, err
	}
	out.TopCountries = []model.CountryCount{}
	for rows.Next() {
		var c model.CountryCount
		if err := rows.Scan(&c.Country, &c.CountryCode, &c.Count); err != nil {
			rows.Close()
			return out, err
		}
		out.TopCountries = append(out.TopCountries, c)
	}
	rows.Close()

	// Duration buckets
	rows, err = s.Pool.Query(ctx, `
		SELECT CASE
			WHEN duration_ms < 10000 THEN 0
			WHEN duration_ms < 60000 THEN 1
			WHEN duration_ms < 300000 THEN 2
			WHEN duration_ms < 900000 THEN 3
			WHEN duration_ms < 3600000 THEN 4
			ELSE 5 END b, count(*)
		FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY b`, from, to)
	if err != nil {
		return out, err
	}
	db := map[int]int64{}
	for rows.Next() {
		var b int
		var cnt int64
		if err := rows.Scan(&b, &cnt); err != nil {
			rows.Close()
			return out, err
		}
		db[b] = cnt
	}
	rows.Close()
	labels := []string{"<10s", "10s–1m", "1–5m", "5–15m", "15–60m", ">1h"}
	out.DurationBuckets = []model.DurationBucket{}
	for i, l := range labels {
		out.DurationBuckets = append(out.DurationBuckets, model.DurationBucket{Label: l, Count: db[i]})
	}

	// Top sources (all-time intel with range session counts)
	out.TopSources = []model.SourceIntel{}
	rows, err = s.Pool.Query(ctx, `
		SELECT s.ip, s.country, s.country_code, s.city, s.latitude, s.longitude, s.asn, s.isp,
		       s.reputation_score, s.listings, s.first_seen, s.last_seen, x.cnt, s.critical_sessions, s.protocols, s.top_classification
		FROM (SELECT source_ip, count(*) cnt FROM sessions WHERE started_at BETWEEN $1 AND $2 GROUP BY source_ip ORDER BY cnt DESC LIMIT 15) x
		JOIN sources s ON s.ip = x.source_ip
		ORDER BY x.cnt DESC`, from, to)
	if err == nil {
		for rows.Next() {
			si, err := scanSource(rows)
			if err != nil {
				rows.Close()
				return out, err
			}
			out.TopSources = append(out.TopSources, si)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
	}

	return out, nil
}
