package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"honeypot/internal/api"
	"honeypot/internal/auth"
	"honeypot/internal/bus"
	"honeypot/internal/dotenv"
	"honeypot/internal/engine"
	"honeypot/internal/enrich"
	"honeypot/internal/ingest"
	"honeypot/internal/producer"
	"honeypot/internal/store"
	"honeypot/internal/ws"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// housekeepingLoop enforces the retention window and refreshes source
// enrichment on a slow cadence, recording deletions in the audit trail.
func housekeepingLoop(ctx context.Context, st *store.Store, initialDays int64, maxmind *enrich.MaxMind, abuse *enrich.AbuseIPDB) {
	days := initialDays
	runRetention := func() {
		settings, err := st.Settings(ctx)
		if err == nil {
			days = settings.RetentionDays
		}
		events, sessions, err := st.EnforceRetention(ctx, days)
		if err != nil {
			log.Printf("[housekeeping] retention error: %v", err)
			return
		}
		if events > 0 || sessions > 0 {
			st.InsertAudit(ctx, "system", "retention.enforced", "settings",
				"purged "+strconv.FormatInt(events, 10)+" events and "+strconv.FormatInt(sessions, 10)+" sessions beyond the "+strconv.FormatInt(days, 10)+"-day window")
			log.Printf("[housekeeping] retention: purged %d events, %d sessions (window: %dd)", events, sessions, days)
		}
	}
	runEnrichment := func() {
		if n, err := st.EnrichSources(ctx); err == nil && n > 0 {
			log.Printf("[housekeeping] enriched %d source record(s)", n)
		}
		// MaxMind geo/ASN enrichment for public sources
		if maxmind != nil {
			if err := maxmind.EnsureDatabase(ctx); err != nil {
				log.Printf("[housekeeping] maxmind: %v", err)
				_ = st.SetIntegrationSync(ctx, "maxmind", false)
				return
			}
			_ = st.SetIntegrationSync(ctx, "maxmind", true)
			ips, err := st.UnenrichedPublicSources(ctx, 5000)
			if err != nil {
				log.Printf("[housekeeping] source query: %v", err)
				return
			}
			updates := make([]store.GeoUpdate, 0, len(ips))
			for _, ip := range ips {
				if result, ok := maxmind.Lookup(ip); ok {
					updates = append(updates, store.GeoUpdate{
						IP: ip, Country: result.Country, CountryCode: result.CountryCode,
						City: result.City, Latitude: result.Latitude, Longitude: result.Longitude,
						ASN: result.ASN, ISP: result.ISP,
					})
				}
			}
			if len(updates) > 0 {
				if n, err := st.ApplyGeoUpdates(ctx, updates); err == nil && n > 0 {
					log.Printf("[housekeeping] maxmind: enriched %d source(s) with geo/ASN", n)
				}
			}
		}
		// AbuseIPDB reputation for the noisiest sources (1/sec, quota-guarded)
		if abuse.Enabled() {
			_ = st.SetIntegrationSync(ctx, "abuseipdb", true)
			ips, err := st.SourcesForReputationCheck(ctx, 60)
			if err == nil && len(ips) > 0 {
				checked := 0
				for _, ip := range ips {
					result, ok := abuse.Check(ctx, ip)
					if !ok {
						break // quota exhausted or rate limited — resume next pass
					}
					if err := st.ApplyAbuseData(ctx, ip, result); err != nil {
						log.Printf("[housekeeping] abuseipdb apply: %v", err)
						break
					}
					checked++
					time.Sleep(time.Second) // 1 req/sec politeness
				}
				if checked > 0 {
					log.Printf("[housekeeping] abuseipdb: checked %d source(s)", checked)
				}
			}
		} else {
			_ = st.SetIntegrationSync(ctx, "abuseipdb", false)
		}
	}
	runRetention()
	runEnrichment()
	retentionTicker := time.NewTicker(10 * time.Minute)
	enrichTicker := time.NewTicker(5 * time.Minute)
	defer retentionTicker.Stop()
	defer enrichTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retentionTicker.C:
			runRetention()
		case <-enrichTicker.C:
			runEnrichment()
		}
	}
}

func main() {
	dotenv.Load()
	port := env("PORT", "8088")
	dsn := env("DATABASE_URL", "postgres://honeypot:honeypot@localhost:5437/honeypot?sslmode=disable")
	redisURL := os.Getenv("REDIS_URL")
	seed := uint32(1337)
	if v, err := strconv.ParseUint(os.Getenv("SEED"), 10, 32); err == nil && v > 0 {
		seed = uint32(v)
	}

	ctx := context.Background()

	log.Printf("[server] connecting to PostgreSQL…")
	st, err := store.Connect(ctx, dsn)
	if err != nil {
		log.Fatalf("[server] database: %v", err)
	}
	defer st.Close()

	seeded, err := st.IsSeeded(ctx)
	if err != nil {
		log.Fatalf("[server] seed check: %v", err)
	}
	if !seeded {
		log.Printf("[server] generating synthetic telemetry (seed %d)…", seed)
		world := engine.Generate(seed, time.Now())
		if err := st.Seed(ctx, world); err != nil {
			log.Fatalf("[server] seed: %v", err)
		}
		log.Printf("[server] seeded %d sessions · %d events · %d sources · %d indicators · %d sensors",
			len(world.Sessions), len(world.Events), len(world.Sources), len(world.Indicators), len(world.Sensors))
	}

	st.InitCounters(ctx)
	if n, err := st.CloseOrphanedActiveSessions(ctx); err == nil && n > 0 {
		log.Printf("[server] closed %d orphaned active sessions from a previous run", n)
	}

	// Seed reports if the table is empty
	reports, err := st.Reports(ctx, "all")
	if err == nil && len(reports) == 0 {
		log.Printf("[server] generating seeded reports…")
		now := time.Now()
		for i := 1; i <= 7; i++ {
			end := now.Add(-time.Duration(i) * 24 * time.Hour)
			if r, err := st.BuildReport(ctx, end.Add(-24*time.Hour), end, "daily"); err == nil {
				_ = st.InsertReport(ctx, r)
			}
		}
		for i := 1; i <= 3; i++ {
			end := now.Add(-time.Duration(i) * 7 * 24 * time.Hour)
			if r, err := st.BuildReport(ctx, end.Add(-7*24*time.Hour), end, "weekly"); err == nil {
				_ = st.InsertReport(ctx, r)
			}
		}
	}

	// Event bus (Redis optional)
	var b bus.Bus
	if redisURL != "" {
		if rb, err := bus.NewRedis(ctx, redisURL); err == nil {
			b = rb
			log.Printf("[server] redis fan-out enabled at %s", redisURL)
		} else {
			log.Printf("[server] redis unavailable (%v) — using in-memory bus", err)
		}
	}
	if b == nil {
		b = bus.NewMemory()
		log.Printf("[server] using in-memory event bus")
	}
	defer b.Close()

	// Live producer
	sensors, err := st.Sensors(ctx)
	if err != nil {
		log.Fatalf("[server] sensors: %v", err)
	}
	book := engine.NewIpBook()
	factory := &engine.Factory{
		Sensors: sensors, Book: book,
		Ctx:           engine.DefaultGenCtx(book, engine.NewRng(seed ^ 0x51ED)),
		NextSessionID: st.NextSessionID,
	}
	hub := ws.NewHub()
	prod := producer.New(st, b, factory, seed)
	prod.Run(ctx)

	// Real-sensor ingest (token-protected)
	ingestToken := env("INGEST_TOKEN", "dev-ingest-token")
	ing := ingest.New(st, b)

	// Dashboard authentication
	authSvc := auth.NewService(st.Pool, os.Getenv("AUTH_SECRET"))
	if err := authSvc.EnsureSchema(ctx); err != nil {
		log.Fatalf("[server] users schema: %v", err)
	}
	bootstrapUser := env("AUTH_USER", "admin")
	bootstrapPass := env("AUTH_PASSWORD", "honeypot-dev")
	if err := authSvc.EnsureDefaultUser(ctx, bootstrapUser, bootstrapPass); err != nil {
		log.Fatalf("[server] bootstrap user: %v", err)
	}

	// Housekeeping: retention enforcement + source enrichment
	retentionDays := st.CurrentRetentionDays(ctx)
	var maxmind *enrich.MaxMind
	if key := os.Getenv("MAXMIND_LICENSE_KEY"); key != "" {
		maxmind = enrich.NewMaxMind(key, env("MAXMIND_DB_DIR", "data/maxmind"))
		log.Printf("[server] MaxMind GeoLite2 enrichment enabled")
	} else {
		log.Printf("[server] MAXMIND_LICENSE_KEY not set — geo enrichment uses heuristic classification only")
	}
	var abuse *enrich.AbuseIPDB
	if key := os.Getenv("ABUSEIPDB_API_KEY"); key != "" {
		abuse = enrich.NewAbuseIPDB(key, env("MAXMIND_DB_DIR", "data/maxmind"))
		log.Printf("[server] AbuseIPDB reputation enrichment enabled (free-tier quota tracked)")
	}
	go housekeepingLoop(ctx, st, retentionDays, maxmind, abuse)

	// Background housekeeping: flag silent live sensors as offline
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if n, err := st.MarkStaleSensors(ctx); err == nil && n > 0 {
				log.Printf("[server] marked %d live sensor(s) offline (heartbeat timeout)", n)
			}
		}
	}()

	// Relay bus → WebSocket clients
	go func() {
		sub := b.Subscribe(ctx)
		for msg := range sub {
			hub.Broadcast(msg)
		}
	}()

	handler := api.New(st, hub, ing, ingestToken, authSvc)
	log.Printf("[server] ingest endpoint active (token: %s…)", ingestToken[:4])
	log.Printf("[server] dashboard auth enabled — bootstrap user %q", bootstrapUser)
	addr := ":" + port
	log.Printf("[server] listening on http://localhost:%s", addr)
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("[server] %v", err)
	}
}
