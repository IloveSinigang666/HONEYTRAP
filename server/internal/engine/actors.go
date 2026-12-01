package engine

import (
	"fmt"
	"strings"

	"honeypot/internal/model"
)

/** Actor behavior profiles — each produces believable, sanitized event sequences. */

type GenCtx struct {
	PickHost     func() string
	PickHostIP   func() string
	PickUserAgent func() string
}

type RawEvent struct {
	OffsetMs   int
	Type       string
	Summary    string
	Severity   model.Severity
	Fields     map[string]string
	Redacted   int
	Techniques []string
}

type Actor struct {
	Key              string
	Label            string
	Protocols        []model.Protocol
	weight           int
	EventsMin, EventsMax int
	DurMin, DurMax       int64 // ms
	ConfMin, ConfMax     float64
	RiskMin, RiskMax     int
	Gen                  func(r *Rng, ctx *GenCtx) []RawEvent
}

func (a Actor) Weight() int { return a.weight }

// WithWeight returns a copy of the actor with an adjusted weight.
func (a Actor) WithWeight(w int) Actor {
	a.weight = w
	return a
}

func userFrom(r *Rng) string { return pickWeighted(r, sshUsers) }

func redact(_ string) string { return "[REDACTED]" }

func uniq(ss ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, list := range ss {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func maxSeverity(list []RawEvent) model.Severity {
	sev := model.SeverityInfo
	for _, e := range list {
		if model.SeverityRank[e.Severity] > model.SeverityRank[sev] {
			sev = e.Severity
		}
	}
	return sev
}

var Actors = []Actor{
	{
		Key: "ssh-bruteforce", Label: "Credential brute force", Protocols: []model.Protocol{"ssh"},
		weight: 26, EventsMin: 6, EventsMax: 42, DurMin: 30_000, DurMax: 1_200_000,
		ConfMin: 0.82, ConfMax: 0.96, RiskMin: 55, RiskMax: 85,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			n := r.Int(6, 42)
			distinct := map[string]bool{}
			offset := r.Int(200, 2500)
			for i := 0; i < n; i++ {
				user := userFrom(r)
				distinct[user] = true
				method := "password"
				if !r.Chance(0.85) {
					method = "keyboard-interactive"
				}
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.failure",
					Summary:  fmt.Sprintf("Password authentication failed for user '%s'", user),
					Severity: sevIf(i == n-1, model.SeverityLow, model.SeverityMedium),
					Fields:   map[string]string{"method": method, "user": user, "password": redact("x"), "attemptsRemaining": fmt.Sprint(r.Int(0, 3))},
					Redacted: 1, Techniques: []string{"T1110", "T1110.001"},
				})
				offset += r.Int(150, 4500)
			}
			if len(distinct) > 6 {
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.pattern.spray",
					Summary:  fmt.Sprintf("Failures observed across %d distinct usernames", len(distinct)),
					Severity: model.SeverityMedium,
					Fields:   map[string]string{"distinctUsers": fmt.Sprint(len(distinct))},
					Techniques: []string{"T1110.003"},
				})
			}
			return events
		},
	},
	{
		Key: "ssh-postauth", Label: "Post-auth shell activity", Protocols: []model.Protocol{"ssh"},
		weight: 4, EventsMin: 4, EventsMax: 12, DurMin: 60_000, DurMax: 900_000,
		ConfMin: 0.72, ConfMax: 0.90, RiskMin: 78, RiskMax: 96,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			user := pickWeighted(r, decoyAcceptUsers)
			offset := r.Int(1000, 4000)
			events = append(events, RawEvent{
				OffsetMs: offset, Type: "auth.success",
				Summary:  fmt.Sprintf("Accepted password for user '%s' (decoy credential)", user),
				Severity: model.SeverityHigh,
				Fields:   map[string]string{"method": "password", "user": user, "password": redact("x"), "decoy": "true"},
				Redacted: 1, Techniques: []string{"T1078"},
			})
			offset += r.Int(2000, 8000)
			stage := r.Int(4, 10)
			for i := 0; i < stage; i++ {
				var cmd string
				switch {
				case i < 2:
					cmd = r.Pick(sshCommandsBenign)
				case i < 5:
					cmd = r.Pick(sshCommandsRecon)
				default:
					cmd = r.Pick(sshCommandsPostExploit)
					if r.Chance(0.5) {
						cmd = strings.ReplaceAll(cmd, "{host}", ctx.PickHost())
					} else {
						cmd = strings.ReplaceAll(cmd, "{host}", ctx.PickHostIP())
					}
				}
				techniques := []string{"T1059", "T1059.004"}
				if strings.Contains(cmd, "uname") || strings.Contains(cmd, "proc/cpuinfo") || strings.Contains(cmd, "free -m") {
					techniques = append(techniques, "T1082")
				}
				if strings.Contains(cmd, "passwd") || strings.Contains(cmd, "mysql.user") {
					techniques = append(techniques, "T1087")
				}
				if strings.Contains(cmd, "shadow") || strings.Contains(cmd, "authorized_keys") || strings.Contains(cmd, ".env") {
					techniques = append(techniques, "T1552", "T1552.001")
				}
				if strings.Contains(cmd, "wget") || strings.Contains(cmd, "curl") {
					techniques = append(techniques, "T1105", "T1071", "T1071.001")
				}
				if strings.Contains(cmd, "useradd") {
					techniques = append(techniques, "T1136")
				}
				if strings.Contains(cmd, "authorized_keys\">>") {
					techniques = append(techniques, "T1098")
				}
				if strings.Contains(cmd, "rm -rf /var/log") {
					techniques = append(techniques, "T1070.006")
				}
				if strings.Contains(cmd, "tar -czf") {
					techniques = append(techniques, "T1041")
				}
				sev := model.SeverityLow
				if i >= 5 {
					sev = model.SeverityCritical
				} else if i >= 2 {
					sev = model.SeverityMedium
				}
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "command.attempt",
					Summary:  "Attempted command: " + cmd,
					Severity: sev,
					Fields:   map[string]string{"shell": "bash", "command": cmd, "executed": "false (evidence only)"},
					Techniques: uniq(techniques),
				})
				offset += r.Int(2000, 45000)
			}
			if r.Chance(0.6) {
				host := ctx.PickHost()
				if r.Chance(0.5) {
					host = ctx.PickHostIP()
				}
				path := r.Pick([]string{"s.sh", "bin/x86_64", "crs.patch", "a/libsys.so"})
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "file.download.attempt",
					Summary:  fmt.Sprintf("Attempted payload fetch from http://%s/%s", host, path),
					Severity: model.SeverityCritical,
					Fields:   map[string]string{"url": fmt.Sprintf("http://%s/%s", host, path), "destination": "/tmp", "executed": "false (evidence only)"},
					Techniques: []string{"T1105"},
				})
			}
			return events
		},
	},
	{
		Key: "mass-scanner", Label: "Network service scanning",
		Protocols: []model.Protocol{"ssh", "http", "ftp", "mysql"},
		weight: 18, EventsMin: 1, EventsMax: 3, DurMin: 8_000, DurMax: 180_000,
		ConfMin: 0.88, ConfMax: 0.97, RiskMin: 20, RiskMax: 45,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			offset := r.Int(100, 1200)
			events = append(events, RawEvent{
				OffsetMs: offset, Type: "handshake",
				Summary:  "Protocol banner exchange (fingerprint probe)",
				Severity: model.SeverityInfo,
				Fields:   map[string]string{"source": "automated scan"},
				Techniques: []string{"T1595", "T1595.001"},
			})
			if r.Chance(0.6) {
				offset += r.Int(500, 8000)
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "scan.probe",
					Summary:  "Service enumeration probe with no follow-up interaction",
					Severity: model.SeverityLow,
					Fields:   map[string]string{"userAgent": ctx.PickUserAgent()},
					Techniques: []string{"T1595", "T1595.002"},
				})
			}
			return events
		},
	},
	{
		Key: "web-prober", Label: "Web application probing", Protocols: []model.Protocol{"http"},
		weight: 16, EventsMin: 4, EventsMax: 18, DurMin: 20_000, DurMax: 600_000,
		ConfMin: 0.82, ConfMax: 0.94, RiskMin: 40, RiskMax: 68,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			n := r.Int(4, 18)
			offset := r.Int(300, 3000)
			for i := 0; i < n; i++ {
				benign := r.Chance(0.15)
				path := r.Pick(httpPathsProbe)
				if benign {
					path = r.Pick(httpPathsBenign)
				}
				sensitive := strings.Contains(path, ".env") || strings.Contains(path, ".git") ||
					strings.Contains(path, "shadow") || strings.Contains(path, "phpinfo") ||
					strings.Contains(path, "heapdump") || strings.Contains(path, "actuator")
				status := "404"
				if sensitive {
					status = "403"
				}
				sev := model.SeverityMedium
				if sensitive {
					sev = model.SeverityHigh
				} else if benign {
					sev = model.SeverityInfo
				}
				techniques := []string{"T1190", "T1595.002"}
				if sensitive {
					techniques = []string{"T1190", "T1552.001"}
				}
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "http.request",
					Summary:  fmt.Sprintf("GET %s → %s", path, status),
					Severity: sev,
					Fields:   map[string]string{"method": "GET", "path": path, "status": status, "userAgent": ctx.PickUserAgent()},
					Techniques: techniques,
				})
				offset += r.Int(200, 6000)
			}
			if r.Chance(0.25) {
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "scan.signatures",
					Summary:  fmt.Sprintf("Requested %d known-vulnerable endpoint signatures", r.Int(8, 24)),
					Severity: model.SeverityMedium,
					Fields:   map[string]string{"classification": "automated vulnerability scan"},
					Techniques: []string{"T1595.002"},
				})
			}
			return events
		},
	},
	{
		Key: "sqli-actor", Label: "SQL injection attempts", Protocols: []model.Protocol{"http"},
		weight: 5, EventsMin: 3, EventsMax: 10, DurMin: 30_000, DurMax: 300_000,
		ConfMin: 0.84, ConfMax: 0.95, RiskMin: 70, RiskMax: 90,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			n := r.Int(3, 10)
			offset := r.Int(500, 4000)
			for i := 0; i < n; i++ {
				roll := r.Next()
				switch {
				case roll < 0.75:
					pattern := r.Pick(sqliPatterns)
					path := r.Pick([]string{"/products.php?id=1", "/item.php?id=42", "/api/v1/users?sort=id", "/search?q=book"})
					events = append(events, RawEvent{
						OffsetMs: offset, Type: "sqli.attempt",
						Summary:  "SQL injection pattern detected in query string",
						Severity: model.SeverityHigh,
						Fields: map[string]string{
							"path":          path,
							"pattern":       fmt.Sprintf("Pattern withheld — %d chars (inert, evidence only)", len(pattern)),
							"encodedPattern": truncStr(base64ish(pattern), 25) + "…",
						},
						Techniques: []string{"T1190"},
					})
				case roll < 0.9:
					events = append(events, RawEvent{
						OffsetMs: offset, Type: "xss.attempt",
						Summary:  "Script injection pattern detected in request",
						Severity: model.SeverityMedium,
						Fields: map[string]string{
							"path":    r.Pick([]string{"/comment", "/search?q=", "/feedback"}),
							"pattern": "Script payload withheld (inert, evidence only)",
						},
						Techniques: []string{"T1190"},
					})
				default:
					p := r.Pick(traversalPaths)
					events = append(events, RawEvent{
						OffsetMs: offset, Type: "path.traversal.attempt",
						Summary:  fmt.Sprintf("Path traversal pattern targeting %s", p),
						Severity: model.SeverityHigh,
						Fields:   map[string]string{"path": "/download?file=" + p, "technique": "directory traversal"},
						Techniques: []string{"T1190", "T1083"},
					})
				}
				offset += r.Int(1000, 15000)
			}
			return events
		},
	},
	{
		Key: "login-stuffer", Label: "Credential stuffing", Protocols: []model.Protocol{"http"},
		weight: 7, EventsMin: 12, EventsMax: 60, DurMin: 60_000, DurMax: 900_000,
		ConfMin: 0.80, ConfMax: 0.93, RiskMin: 50, RiskMax: 78,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			n := r.Int(12, 60)
			path := r.Pick(httpAuthPaths)
			offset := r.Int(300, 2000)
			for i := 0; i < n; i++ {
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.failure",
					Summary:  fmt.Sprintf("Login form authentication failed (POST %s)", path),
					Severity: model.SeverityMedium,
					Fields: map[string]string{"method": "POST", "path": path, "user": userFrom(r), "password": redact("x"), "userAgent": ctx.PickUserAgent()},
					Redacted: 1, Techniques: []string{"T1110", "T1110.004"},
				})
				offset += r.Int(100, 2500)
			}
			return events
		},
	},
	{
		Key: "ftp-anon", Label: "Anonymous FTP access", Protocols: []model.Protocol{"ftp"},
		weight: 6, EventsMin: 3, EventsMax: 9, DurMin: 15_000, DurMax: 240_000,
		ConfMin: 0.66, ConfMax: 0.85, RiskMin: 30, RiskMax: 55,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			offset := r.Int(200, 1500)
			events = append(events, RawEvent{
				OffsetMs: offset, Type: "auth.anonymous",
				Summary:  "ANONYMOUS login attempt against FTP service",
				Severity: model.SeverityMedium,
				Fields:   map[string]string{"user": "anonymous", "password": redact("guest@example.com"), "method": "anonymous"},
				Redacted: 1, Techniques: []string{"T1078", "T1078.001"},
			})
			offset += r.Int(500, 4000)
			n := r.Int(2, 7)
			for i := 0; i < n; i++ {
				cmd := r.Pick(ftpCommands)
				upload := strings.HasPrefix(cmd, "STOR")
				retr := strings.HasPrefix(cmd, "RETR")
				sev := model.SeverityLow
				if upload {
					sev = model.SeverityHigh
				} else if retr {
					sev = model.SeverityMedium
				}
				summary := "FTP command issued: " + cmd
				techniques := []string{"T1078.001"}
				if retr {
					techniques = []string{"T1083"}
				}
				if upload {
					summary = "Attempted file upload: " + cmd[5:]
					techniques = []string{"T1505.003"}
				}
				events = append(events, RawEvent{
					OffsetMs: offset, Type: map[bool]string{true: "file.upload.attempt", false: "ftp.command"}[upload],
					Summary: summary, Severity: sev,
					Fields: map[string]string{"command": cmd, "executed": "false (evidence only)"},
					Techniques: techniques,
				})
				offset += r.Int(800, 9000)
			}
			return events
		},
	},
	{
		Key: "ftp-credscan", Label: "FTP credential brute force", Protocols: []model.Protocol{"ftp"},
		weight: 4, EventsMin: 6, EventsMax: 30, DurMin: 30_000, DurMax: 600_000,
		ConfMin: 0.78, ConfMax: 0.92, RiskMin: 45, RiskMax: 72,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			n := r.Int(6, 30)
			offset := r.Int(200, 2000)
			for i := 0; i < n; i++ {
				user := userFrom(r)
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.failure",
					Summary:  fmt.Sprintf("FTP authentication failed for user '%s'", user),
					Severity: model.SeverityMedium,
					Fields:   map[string]string{"user": user, "password": redact("x")},
					Redacted: 1, Techniques: []string{"T1110", "T1110.001"},
				})
				offset += r.Int(200, 5000)
			}
			return events
		},
	},
	{
		Key: "mysql-recon", Label: "Database credential attacks", Protocols: []model.Protocol{"mysql"},
		weight: 7, EventsMin: 4, EventsMax: 26, DurMin: 20_000, DurMax: 480_000,
		ConfMin: 0.76, ConfMax: 0.92, RiskMin: 48, RiskMax: 82,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			events := []RawEvent{}
			offset := r.Int(200, 1800)
			events = append(events, RawEvent{
				OffsetMs: offset, Type: "handshake",
				Summary:  "MySQL client handshake initiated",
				Severity: model.SeverityInfo,
				Fields:   map[string]string{"clientVersion": r.Pick([]string{"8.0.32", "8.0.36", "5.7.44"}), "authPlugin": "caching_sha2_password"},
				Techniques: []string{"T1595"},
			})
			offset += r.Int(400, 3000)
			n := r.Int(3, 24)
			for i := 0; i < n; i++ {
				user := pickWeighted(r, mysqlUsers)
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.failure",
					Summary:  fmt.Sprintf("MySQL authentication failed for user '%s'", user),
					Severity: model.SeverityMedium,
					Fields: map[string]string{
						"user": user, "password": redact("x"),
						"database": r.Pick([]string{"mysql", "wordpress", "shop", "appdb"}),
					},
					Redacted: 1, Techniques: []string{"T1110", "T1110.001"},
				})
				offset += r.Int(300, 6000)
			}
			if r.Chance(0.35) {
				user := pickWeighted(r, decoyAcceptUsers)
				events = append(events, RawEvent{
					OffsetMs: offset, Type: "auth.success",
					Summary:  fmt.Sprintf("MySQL authentication succeeded for user '%s' (decoy credential)", user),
					Severity: model.SeverityHigh,
					Fields:   map[string]string{"user": user, "password": redact("x"), "decoy": "true"},
					Redacted: 1, Techniques: []string{"T1078"},
				})
				offset += r.Int(1000, 5000)
				for i := 0; i < r.Int(1, 3); i++ {
					q := r.Pick(mysqlQueriesSuspicious)
					techniques := map[string]bool{"T1087": true}
					if strings.Contains(q, "mysql.user") {
						techniques["T1552"] = true
					}
					if strings.Contains(q, "load_file") {
						techniques["T1552.001"] = true
					}
					if strings.Contains(q, "CREATE USER") || strings.Contains(q, "GRANT") {
						techniques["T1136"] = true
					}
					keys := make([]string, 0, len(techniques))
					for k := range techniques {
						keys = append(keys, k)
					}
					events = append(events, RawEvent{
						OffsetMs: offset, Type: "query.suspicious",
						Summary:  "Sensitive query attempted against decoy database",
						Severity: model.SeverityCritical,
						Fields:   map[string]string{"query": q, "executed": "false (evidence only)"},
						Techniques: keys,
					})
					offset += r.Int(1000, 8000)
				}
			}
			return events
		},
	},
	{
		Key: "research-scanner", Label: "Known research scanner",
		Protocols: []model.Protocol{"ssh", "http", "ftp", "mysql"},
		weight: 9, EventsMin: 1, EventsMax: 2, DurMin: 4_000, DurMax: 60_000,
		ConfMin: 0.97, ConfMax: 0.99, RiskMin: 2, RiskMax: 12,
		Gen: func(r *Rng, ctx *GenCtx) []RawEvent {
			return []RawEvent{{
				OffsetMs: r.Int(50, 600), Type: "handshake",
				Summary:  "Internet-wide research scan (documented crawler)",
				Severity: model.SeverityInfo,
				Fields: map[string]string{
					"userAgent":      r.Pick([]string{"ZGrab/0.1.0", "Masscan/1.3.2", "CensysInspect/1.0.0"}),
					"classification": "research",
				},
				Techniques: []string{"T1595"},
			}}
		},
	},
}

func sevIf(cond bool, a, b model.Severity) model.Severity {
	if cond {
		return a
	}
	return b
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// base64ish produces a short deterministic blob placeholder for withheld patterns.
func base64ish(s string) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, 24)
	var acc uint32
	var bits uint
	for i := 0; i < len(s); i++ {
		acc = acc<<8 | uint32(s[i])
		bits += 8
		for bits >= 6 {
			bits -= 6
			out = append(out, chars[(acc>>bits)&63])
		}
	}
	if len(out) > 24 {
		out = out[:24]
	}
	return string(out)
}
