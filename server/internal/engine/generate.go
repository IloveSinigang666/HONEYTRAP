package engine

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"honeypot/internal/model"
)

const (
	Hour = time.Hour
	Day  = 24 * Hour
)

func iso(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

/** IP assignment with per-actor caches, so "the same attacker returns". */

type IpBook struct {
	byActor map[string][]string
	geoByIP map[string]GeoEntry
}

func NewIpBook() *IpBook {
	return &IpBook{byActor: map[string][]string{}, geoByIP: map[string]GeoEntry{}}
}

func (b *IpBook) Assign(r *Rng, actorKey string) (string, GeoEntry) {
	if cached := b.byActor[actorKey]; len(cached) > 0 && r.Chance(0.62) {
		ip := r.Pick(cached)
		return ip, b.geoByIP[ip]
	}
	geo := r.Weighted(GeoPool)
	block := r.Pick(geo.Blocks)
	ip := fmt.Sprintf("%s%d.%d", block, r.Int(1, 254), r.Int(1, 254))
	b.geoByIP[ip] = geo
	if len(b.byActor[actorKey]) < 8 {
		b.byActor[actorKey] = append(b.byActor[actorKey], ip)
	}
	return ip, geo
}

func (b *IpBook) GeoFor(ip string) (GeoEntry, bool) {
	g, ok := b.geoByIP[ip]
	return g, ok
}

/** World — the full generated dataset, ready for bulk insert. */

type SourceRow struct {
	IP                string
	Geo               GeoEntry
	ReputationScore   int
	Listings          []string
	FirstSeen         string
	LastSeen          string
	LastEventAt       string
	TotalSessions     int
	CriticalSessions  int
	Protocols         []model.Protocol
	TopClassification string
}

type NoteRow struct {
	ID        string
	SessionID string
	Author    string
	CreatedAt string
	Body      string
}

type World struct {
	Seed       uint32
	Sensors    []model.Sensor
	Sessions   []model.Session
	Events     []model.SecurityEvent
	Notes      []NoteRow
	Sources    map[string]*SourceRow
	Indicators []model.Indicator
	AuditLogs  []model.AuditLog
	Book       *IpBook
	Pending    []PendingSession
	ctx        GenCtx

	sessCounter int
	evtCounter  int
	classCounts map[string]map[string]int
}

func (w *World) nextSessionID() string {
	w.sessCounter++
	return fmt.Sprintf("SES-%06X", w.sessCounter)
}

func (w *World) nextEventID() string {
	w.evtCounter++
	return fmt.Sprintf("EVT-%07X", w.evtCounter)
}

func (w *World) ensureSource(ip string, geo GeoEntry) *SourceRow {
	if s, ok := w.Sources[ip]; ok {
		return s
	}
	s := &SourceRow{
		IP: ip, Geo: geo,
		Listings:  []string{},
		Protocols: []model.Protocol{},
	}
	w.Sources[ip] = s
	return s
}

func (w *World) registerSession(s *model.Session) {
	if src := w.Sources[s.SourceIP]; src != nil {
		src.TotalSessions++
		if s.Severity == model.SeverityHigh || s.Severity == model.SeverityCritical {
			src.CriticalSessions++
		}
		found := false
		for _, p := range src.Protocols {
			if p == s.Protocol {
				found = true
			}
		}
		if !found {
			src.Protocols = append(src.Protocols, s.Protocol)
		}
	}
	if w.classCounts[s.SourceIP] == nil {
		w.classCounts[s.SourceIP] = map[string]int{}
	}
	w.classCounts[s.SourceIP][s.Classification]++
}

func (w *World) emitEvent(session *model.Session, raw RawEvent, ts time.Time) model.SecurityEvent {
	fields := raw.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	ev := model.SecurityEvent{
		ID:           w.nextEventID(),
		SessionID:    session.ID,
		SensorID:     session.SensorID,
		Protocol:     session.Protocol,
		Timestamp:    iso(ts),
		SourceIP:     session.SourceIP,
		Type:         raw.Type,
		Summary:      raw.Summary,
		Severity:     raw.Severity,
		Detail:       model.SanitizedDetail{Fields: fields, RedactedCount: raw.Redacted},
		TechniqueIDs: raw.Techniques,
	}
	w.Events = append(w.Events, ev)
	session.EventCount++
	if src := w.Sources[session.SourceIP]; src != nil {
		src.LastEventAt = ev.Timestamp
		if src.FirstSeen == "" {
			src.FirstSeen = ev.Timestamp
		}
	}
	return ev
}

/** Sensors */

func buildSensors(now time.Time) []model.Sensor {
	type def struct {
		id, name, segment, bind, banner, os, version string
		protocol     model.Protocol
		status       model.SensorStatus
		uptimePct    float64
		heartbeatMin int
	}
	defs := []def{
		{"hp-ssh-01", "edge-ssh-01", "dmz-edge", "10.0.40.11:22", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "Ubuntu 22.04 LTS", "sensor 2.4.1", "ssh", "online", 99.94, 1},
		{"hp-ssh-02", "core-ssh-02", "core-lab", "10.0.41.11:2222", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2", "Debian 12", "sensor 2.4.1", "ssh", "online", 99.71, 2},
		{"hp-http-01", "edge-http-01", "dmz-edge", "10.0.40.21:8080", "nginx/1.24.0 (Ubuntu)", "Ubuntu 22.04 LTS", "sensor 2.4.1", "http", "online", 99.88, 1},
		{"hp-http-02", "app-http-02", "core-lab", "10.0.41.21:80", "Apache/2.4.57 (Debian)", "Debian 12", "sensor 2.3.9", "http", "online", 99.65, 3},
		{"hp-ftp-01", "edge-ftp-01", "dmz-edge", "10.0.40.31:21", "vsftpd 3.0.5", "Ubuntu 22.04 LTS", "sensor 2.3.9", "ftp", "degraded", 97.18, 7},
		{"hp-ftp-02", "lab-ftp-02", "research-vlan", "10.0.42.31:2121", "ProFTPD 1.3.8", "Rocky Linux 9", "sensor 2.4.1", "ftp", "online", 99.99, 1},
		{"hp-mysql-01", "core-mysql-01", "core-lab", "10.0.41.41:3306", "MySQL 8.0.36", "Ubuntu 22.04 LTS", "sensor 2.4.1", "mysql", "online", 99.92, 1},
		{"hp-mysql-02", "lab-mysql-02", "research-vlan", "10.0.42.41:3306", "MySQL 8.0.32", "Rocky Linux 9", "sensor 2.3.6", "mysql", "offline", 61.42, 3 * 24 * 60},
	}
	r := NewRng(977)
	out := make([]model.Sensor, 0, len(defs))
	for _, d := range defs {
		profile := model.ServiceProfile{
			Banner: d.banner, OsFingerprint: d.os,
			MaxSessions: r.Int(8, 64), PromptDelayMs: r.Int(150, 1200),
			DecoyCredentials: []string{}, Enabled: d.status != "offline",
		}
		switch d.protocol {
		case "ssh":
			profile.DecoyCredentials = []string{"admin", "deploy", "ubuntu"}
		case "mysql":
			profile.DecoyCredentials = []string{"admin", "wordpress"}
		}
		out = append(out, model.Sensor{
			ID: d.id, Name: d.name, Protocol: d.protocol, Segment: d.segment,
			Status: d.status, BindAddress: d.bind, Version: d.version,
			UptimeSeconds: int64(d.uptimePct * 0.01 * 30 * 24),
			UptimePct:     d.uptimePct,
			LastHeartbeat: iso(now.Add(-time.Duration(d.heartbeatMin) * time.Minute)),
			Profile:       profile,
			CreatedAt:     iso(now.Add(-30 * Day)),
		})
	}
	return out
}

/** Session construction shared by history + live producer. */

type BuiltSession struct {
	Session *model.Session
	Raw     []RawEvent
}

type Factory struct {
	Sensors       []model.Sensor
	Book          *IpBook
	Ctx           GenCtx
	NextSessionID func() string
}

func (w *World) Factory() *Factory {
	return &Factory{Sensors: w.Sensors, Book: w.Book, Ctx: w.ctx, NextSessionID: w.nextSessionID}
}

func (f *Factory) NewSession(r *Rng, actor Actor, start time.Time) BuiltSession {
	protocol := r.Pick(actor.Protocols)
	var candidates []model.Sensor
	for _, s := range f.Sensors {
		if s.Protocol == protocol && s.Status != "offline" && s.Profile.Enabled {
			candidates = append(candidates, s)
		}
	}
	var sensor model.Sensor
	if len(candidates) > 0 {
		sensor = r.Pick(candidates)
	} else {
		for _, s := range f.Sensors {
			if s.Protocol == protocol {
				sensor = s
				break
			}
		}
	}
	ip, _ := f.Book.Assign(r, actor.Key)
	raw := actor.Gen(r, &f.Ctx)
	maxOffset := 0
	for _, e := range raw {
		if e.OffsetMs > maxOffset {
			maxOffset = e.OffsetMs
		}
	}
	duration := actor.DurMin
	if d := int64(maxOffset) + int64(r.Int(2000, 30000)); d > duration {
		duration = d
	}
	ended := start.Add(time.Duration(duration) * time.Millisecond)
	statuses := []struct {
		v model.InvestigationStatus
		w int
	}{{"new", 46}, {"triage", 20}, {"investigating", 14}, {"resolved", 18}, {"ignored", 2}}
	inv := model.InvestigationStatus("new")
	{
		total := 0
		for _, s := range statuses {
			total += s.w
		}
		x := int(r.Next() * float64(total))
		for _, s := range statuses {
			x -= s.w
			if x <= 0 {
				inv = s.v
				break
			}
		}
	}
	techniques := make([]string, 0)
	for _, e := range raw {
		techniques = uniq(techniques, e.Techniques)
	}
	session := &model.Session{
		ID:                       f.NextSessionID(),
		SensorID:                 sensor.ID,
		Protocol:                 protocol,
		SourceIP:                 ip,
		StartedAt:                iso(start),
		EndedAt:                  ptrString(iso(ended)),
		DurationMs:               duration,
		EventCount:               0,
		Severity:                 maxSeverity(raw),
		Status:                   "closed",
		Classification:           actor.Label,
		ClassificationConfidence: r.Float(actor.ConfMin, actor.ConfMax, 2),
		TechniqueIDs:             techniques,
		InvestigationStatus:      inv,
		RiskScore:                int64(r.Int(actor.RiskMin, actor.RiskMax)),
		AnalystNotes:             []model.AnalystNote{},
	}
	return BuiltSession{Session: session, Raw: raw}
}

func ptrString(s string) *string { return &s }

// DefaultGenCtx builds the shared generation context for the live producer.
func DefaultGenCtx(book *IpBook, r *Rng) GenCtx {
	return GenCtx{
		PickHost:     func() string { return pickWeighted(r, externalHosts) },
		PickHostIP:   func() string { ip, _ := book.Assign(r, "__hostip"); return ip },
		PickUserAgent: func() string { return pickWeighted(r, userAgents) },
	}
}

/** Finalization: reputation scores, indicators, notes, audit logs. */

func (w *World) finalize(r *Rng, now time.Time) {
	for _, src := range w.Sources {
		per := w.classCounts[src.IP]
		top, max := "", 0
		for k, v := range per {
			if v > max {
				max, top = v, k
			}
		}
		src.TopClassification = top
		if top == "" {
			src.TopClassification = "Unclassified"
		}
		score := int(30+math.Log10(float64(src.TotalSessions+1))*24) + src.CriticalSessions*2
		if score > 97 {
			score = 97
		}
		if src.TopClassification == "Known research scanner" && score > 34 {
			score = 34
		}
		src.ReputationScore = score
		if score > 58 {
			n := (score - 50) / 14
			if n < 1 {
				n = 1
			}
			if n > len(blacklistNames) {
				n = len(blacklistNames)
			}
			src.Listings = blacklistNames[:n]
		}
	}

	// IP indicators — top non-research sources
	var entries []*SourceRow
	for _, s := range w.Sources {
		if s.TopClassification != "Known research scanner" {
			entries = append(entries, s)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].TotalSessions > entries[j].TotalSessions })
	if len(entries) > 14 {
		entries = entries[:14]
	}
	iocN := 1000
	nextIoc := func() string { iocN++; return fmt.Sprintf("IOC-%06X", iocN) }
	for _, src := range entries {
		score := int(34+math.Log10(float64(src.TotalSessions+1))*26) + src.CriticalSessions*2
		if score > 97 {
			score = 97
		}
		src.ReputationScore = score
		listings := []string{}
		for bi, name := range blacklistNames {
			if score-bi*9 > 52 {
				listings = append(listings, name)
			}
		}
		if len(listings) > 3 {
			listings = listings[:r.Int(1, 3)]
		}
		src.Listings = listings
		conf := score + r.Int(-6, 6)
		if conf < 38 {
			conf = 38
		}
		if conf > 97 {
			conf = 97
		}
		sev := model.SeverityLow
		switch {
		case score > 78:
			sev = model.SeverityCritical
		case score > 60:
			sev = model.SeverityHigh
		case score > 45:
			sev = model.SeverityMedium
		}
		sourceTag := "internal-correlation"
		if r.Chance(0.5) {
			sourceTag = "abuseipdb-sync"
		}
		tags := IndicatorTagByClassification[src.TopClassification]
		if tags == nil {
			tags = []string{"observed"}
		}
		w.Indicators = append(w.Indicators, model.Indicator{
			ID: nextIoc(), Type: "ip", Value: src.IP,
			Confidence: int64(conf), Severity: sev,
			Sources:     []string{"honeypot-network", sourceTag},
			FirstSeen:   src.FirstSeen, LastSeen: src.LastSeen,
			OccurrenceCount: int64(src.TotalSessions),
			RelatedTechniqueIDs: []string{},
			Tags: tags, Status: "active",
		})
	}

	domains := []struct {
		value      string
		techniques []string
		tag        string
		base       int
	}{
		{"cdn-update-check.com", []string{"T1105", "T1071.001"}, "malware distribution", 41},
		{"metrics-collector.net", []string{"T1041", "T1071.001"}, "c2", 28},
		{"wp-plugins-cache.net", []string{"T1105"}, "malware distribution", 17},
		{"ntp-sync-services.com", []string{"T1048"}, "exfiltration", 9},
	}
	for idx, d := range domains {
		sev := model.SeverityHigh
		if d.tag == "c2" {
			sev = model.SeverityCritical
		}
		w.Indicators = append(w.Indicators, model.Indicator{
			ID: nextIoc(), Type: "domain", Value: d.value,
			Confidence: int64(r.Int(62, 88)), Severity: sev,
			Sources:     []string{"honeypot-network", "misp-feed"},
			FirstSeen:   iso(now.Add(-time.Duration(r.Int(6, 26)) * Day)),
			LastSeen:    iso(now.Add(-time.Duration(r.Int(1, 20)) * Hour)),
			OccurrenceCount: int64(d.base + r.Int(0, 18) + idx),
			RelatedTechniqueIDs: d.techniques,
			Tags: []string{d.tag}, Status: "active",
		})
	}

	for _, ua := range []string{"Masscan/1.3.2", "ZGrab/0.1.0", "python-requests/2.31.0"} {
		w.Indicators = append(w.Indicators, model.Indicator{
			ID: nextIoc(), Type: "user-agent", Value: ua,
			Confidence: int64(r.Int(48, 70)), Severity: model.SeverityMedium,
			Sources:     []string{"honeypot-network"},
			FirstSeen:   iso(now.Add(-time.Duration(r.Int(10, 28)) * Day)),
			LastSeen:    iso(now.Add(-time.Duration(r.Int(1, 48)) * Hour)),
			OccurrenceCount: int64(r.Int(60, 900)),
			RelatedTechniqueIDs: []string{"T1595"},
			Tags: []string{"scanner"}, Status: "active",
		})
	}

	for range []int{0, 1} {
		w.Indicators = append(w.Indicators, model.Indicator{
			ID: nextIoc(), Type: "file-hash",
			Value:      "sha256:" + r.Sha256Like(),
			Confidence: int64(r.Int(70, 92)), Severity: model.SeverityCritical,
			Sources:     []string{"honeypot-network", "virustotal-sync"},
			FirstSeen:   iso(now.Add(-time.Duration(r.Int(8, 24)) * Day)),
			LastSeen:    iso(now.Add(-time.Duration(r.Int(2, 72)) * Hour)),
			OccurrenceCount: int64(r.Int(3, 26)),
			RelatedTechniqueIDs: []string{"T1105"},
			Tags: []string{"malware", "dropper"}, Status: "active",
		})
	}

	// Analyst notes on notable sessions
	noteTemplates := []struct {
		re   string
		body string
	}{
		{`(?i)brute force|stuffing`, "Persistent source across multiple days. Listed on DATAPLANE_SSH — recommend blocklist sync."},
		{`(?i)post-auth`, "Decoy credential accepted; all commands captured as evidence and never executed. Payload fetch blocked at egress."},
		{`(?i)SQL injection`, "Classic injection patterns against legacy endpoints. Application is a decoy — nothing to disclose."},
		{`(?i)research`, "Documented research crawler (Censys/Shodan class). Marked low priority."},
		{`(?i)scanning`, "Recon sweep across all four sensors within 90 seconds."},
		{`(?i)FTP`, "Anonymous access attempt with upload probing — webroot is not shared with any real service."},
		{`(?i)Database`, "Password guessing against MySQL decoy. Information schema queries captured for evidence."},
	}
	for i := range w.Sessions {
		s := &w.Sessions[i]
		if s.Severity != model.SeverityHigh && s.Severity != model.SeverityCritical {
			continue
		}
		if !r.Chance(0.22) {
			continue
		}
		start, err := time.Parse(time.RFC3339Nano, s.StartedAt)
		if err != nil {
			continue
		}
		body := "Reviewed — behavior consistent with automated tooling."
		for _, tpl := range noteTemplates {
			if matchSimple(tpl.re, s.Classification) {
				body = tpl.body
				break
			}
		}
		note := model.AnalystNote{
			ID:        "NOTE-" + r.Hex(6),
			Author:    r.Pick(analystNames),
			CreatedAt: iso(start.Add(time.Duration(s.DurationMs)*time.Millisecond + time.Duration(r.Int(5, 90))*time.Minute)),
			Body:      body,
		}
		s.AnalystNotes = append(s.AnalystNotes, note)
		w.Notes = append(w.Notes, NoteRow{ID: note.ID, SessionID: s.ID, Author: note.Author, CreatedAt: note.CreatedAt, Body: note.Body})
	}

	// Audit log history
	type auditTpl struct{ action, target, detail string }
	auditTemplates := []auditTpl{
		{"auth.login", "session", "SSO sign-in from 10.0.10.24 (analyst-01)"},
		{"sensor.profile.updated", "hp-ssh-01", "banner updated to SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
		{"sensor.profile.updated", "hp-http-02", "max sessions raised to 48"},
		{"session.status.changed", "SES-", "investigation status set to resolved"},
		{"indicator.created", "IOC-", "domain indicator added from MISP feed sync"},
		{"indicator.retired", "IOC-", "marked false-positive after analyst review"},
		{"report.generated", "report", "weekly summary generated automatically"},
		{"settings.updated", "settings", "retention window extended to 30 days"},
		{"integration.synced", "abuseipdb", "reputation sync completed (1,204 lookups)"},
		{"export.download", "indicators", "STIX 2.1 bundle exported"},
	}
	logs := make([]model.AuditLog, 0, 26)
	for i := 0; i < 26; i++ {
		tpl := r.Pick(auditTemplates)
		at := now.Add(-time.Duration(r.Int(1, 7))*Day - time.Duration(r.Int(0, 23))*Hour - time.Duration(r.Int(0, 59))*time.Minute)
		actor := r.Pick(analystNames)
		if r.Chance(0.25) {
			actor = "system"
		}
		outcome := "success"
		if r.Chance(0.03) {
			outcome = "failure"
		}
		target := tpl.target
		if !strings.HasPrefix(tpl.action, "sensor.") {
			target += r.Hex(4)
		}
		logs = append(logs, model.AuditLog{
			ID: fmt.Sprintf("AUD-%04d", i), At: iso(at), Actor: actor,
			Action: tpl.action, Target: target, Detail: tpl.detail, Outcome: outcome,
		})
	}
	sort.Slice(logs, func(i, j int) bool { return logs[i].At > logs[j].At })
	w.AuditLogs = logs
}

// matchSimple is a tiny substring/keyword matcher standing in for the note templates.
func matchSimple(pattern, s string) bool {
	p := strings.ToLower(pattern)
	s = strings.ToLower(s)
	p = strings.TrimPrefix(p, "(?)i")
	p = strings.TrimPrefix(p, "(?i)")
	for _, alt := range strings.Split(p, "|") {
		alt = strings.Trim(alt, " ")
		if alt != "" && strings.Contains(s, alt) {
			return true
		}
	}
	return false
}

/** Generate — the full 30-day dataset. */

func Generate(seed uint32, now time.Time) *World {
	r := NewRng(seed)
	w := &World{
		Seed:        seed,
		Sensors:     buildSensors(now),
		Sources:     map[string]*SourceRow{},
		Book:        NewIpBook(),
		classCounts: map[string]map[string]int{},
	}
	w.ctx = GenCtx{
		PickHost: func() string { return pickWeighted(r, externalHosts) },
		PickHostIP: func() string {
			ip, _ := w.Book.Assign(r, "__hostip")
			return ip
		},
		PickUserAgent: func() string { return pickWeighted(r, userAgents) },
	}
	factory := w.Factory()

	for daysAgo := 29; daysAgo >= 0; daysAgo-- {
		dayStart := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC).Add(-time.Duration(daysAgo) * Day)
		weekday := dayStart.Weekday()
		base := r.Int(300, 420)
		factor := 1.0
		if weekday == time.Sunday || weekday == time.Saturday {
			factor = 0.82
		}
		count := int(float64(base) * factor)
		for i := 0; i < count; i++ {
			actor := r.Weighted(Actors)
			biased := math.Pow(r.Next(), 0.62)
			offset := time.Duration(biased * float64(Day))
			if h := int(offset.Hours()); h >= 8 && h < 17 && r.Chance(0.45) {
				offset = (offset + 12*Hour) % Day
			}
			start := dayStart.Add(offset)
			if start.After(now.Add(-2 * time.Minute)) {
				continue
			}
			built := factory.NewSession(r, actor, start)
			if geo, ok := w.Book.GeoFor(built.Session.SourceIP); ok {
				w.ensureSource(built.Session.SourceIP, geo)
			}
			activeWindow := start.After(now.Add(-9 * time.Minute))
			if !activeWindow {
				built.Session.Status = "closed"
				for _, ev := range built.Raw {
					w.emitEvent(built.Session, ev, start.Add(time.Duration(ev.OffsetMs)*time.Millisecond))
				}
			} else {
				built.Session.Status = "active"
				built.Session.EndedAt = nil
				built.Session.DurationMs = int64(now.Sub(start) / time.Millisecond)
				if len(built.Raw) > 0 {
					first := built.Raw[0]
					built.Raw = built.Raw[1:]
					w.emitEvent(built.Session, first, start.Add(time.Duration(first.OffsetMs)*time.Millisecond))
				}
				w.Pending = append(w.Pending, PendingSession{Session: built.Session, Raw: built.Raw})
			}
			w.Sessions = append(w.Sessions, *built.Session)
			w.registerSession(built.Session)
		}
	}

	sort.SliceStable(w.Sessions, func(i, j int) bool { return w.Sessions[i].StartedAt < w.Sessions[j].StartedAt })
	w.finalize(r, now)
	return w
}

// PendingSession tracks live sessions with unemitted events.
type PendingSession struct {
	Session *model.Session
	Raw     []RawEvent
}
