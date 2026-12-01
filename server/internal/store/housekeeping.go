package store

import (
	"context"

	"honeypot/internal/enrich"
)

// EnforceRetention deletes events and closed sessions older than the window.
// Returns the number of events and sessions removed.
func (s *Store) EnforceRetention(ctx context.Context, days int64) (int64, int64, error) {
	if days < 1 {
		days = 1
	}
	tag, err := s.Pool.Exec(ctx,
		`DELETE FROM events WHERE ts < now() - make_interval(days => $1)`, days)
	if err != nil {
		return 0, 0, err
	}
	eventsDeleted := tag.RowsAffected()

	tag, err = s.Pool.Exec(ctx, `
		DELETE FROM sessions
		WHERE status = 'closed' AND started_at < now() - make_interval(days => $1)`, days)
	if err != nil {
		return eventsDeleted, 0, err
	}
	return eventsDeleted, tag.RowsAffected(), nil
}

// EnrichSources classifies private/loopback addresses and recomputes
// reputation scores for sources seen by live sensors.
func (s *Store) EnrichSources(ctx context.Context) (int64, error) {
	// Private & loopback classification
	tag, err := s.Pool.Exec(ctx, `
		UPDATE sources SET
		  country = CASE
		    WHEN ip LIKE '127.%' THEN 'Loopback'
		    ELSE 'Private network' END,
		  country_code = '--',
		  city = CASE
		    WHEN ip LIKE '127.%' THEN 'Loopback'
		    ELSE 'RFC1918' END,
		  isp = CASE
		    WHEN ip LIKE '127.%' THEN 'Loopback interface'
		    WHEN ip LIKE '10.%' OR ip LIKE '192.168.%' THEN 'RFC1918 private'
		    WHEN ip LIKE '172.%' THEN 'RFC1918 private'
		    ELSE 'Link-local' END
		WHERE (ip LIKE '127.%' OR ip LIKE '10.%' OR ip LIKE '192.168.%' OR ip LIKE '172.16.%'
		       OR ip LIKE '172.17.%' OR ip LIKE '172.18.%' OR ip LIKE '172.19.%' OR ip LIKE '172.2%'
		       OR ip LIKE '172.30.%' OR ip LIKE '172.31.%' OR ip LIKE '169.254.%')
		  AND country = 'Unknown'`)
	if err != nil {
		return 0, err
	}
	updated := tag.RowsAffected()

	// Reputation recompute for live-activity sources (defensive heuristic —
	// observed volume + severity mix; deliberately not proof of malice).
	_, err = s.Pool.Exec(ctx, `
		UPDATE sources SET
		  reputation_score = LEAST(97, GREATEST(5,
		    30 + (log(total_sessions + 1) * 20)::int + critical_sessions * 3))
		WHERE top_classification = 'Live sensor activity' AND total_sessions > 0`)
	if err != nil {
		return updated, err
	}
	return updated, nil
}

// UnenrichedPublicSources lists public IPs still missing geo attribution.
func (s *Store) UnenrichedPublicSources(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT ip FROM sources
		WHERE country IN ('Unknown', '')
		  AND ip NOT LIKE '127.%' AND ip NOT LIKE '10.%' AND ip NOT LIKE '192.168.%'
		  AND ip NOT LIKE '172.16.%' AND ip NOT LIKE '172.17.%' AND ip NOT LIKE '172.18.%'
		  AND ip NOT LIKE '172.19.%' AND ip NOT LIKE '172.2%' AND ip NOT LIKE '172.30.%'
		  AND ip NOT LIKE '172.31.%' AND ip NOT LIKE '169.254.%'
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

type GeoUpdate struct {
	IP          string
	Country     string
	CountryCode string
	City        string
	Latitude    float64
	Longitude   float64
	ASN         string
	ISP         string
}

// ApplyGeoUpdates writes enrichment results back to the sources table.
func (s *Store) ApplyGeoUpdates(ctx context.Context, updates []GeoUpdate) (int64, error) {
	var total int64
	for _, u := range updates {
		tag, err := s.Pool.Exec(ctx, `
			UPDATE sources SET
			  country = $2, country_code = $3, city = $4,
			  latitude = $5, longitude = $6, asn = $7, isp = $8
			WHERE ip = $1`,
			u.IP, u.Country, u.CountryCode, u.City, u.Latitude, u.Longitude, u.ASN, u.ISP)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

// SourcesForReputationCheck lists the noisiest sources due for an external
// reputation check (never checked, or last checked more than 7 days ago).
func (s *Store) SourcesForReputationCheck(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT ip FROM sources
		WHERE total_sessions > 0
		  AND (abuse_checked_at IS NULL OR abuse_checked_at < now() - interval '7 days')
		ORDER BY total_sessions DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// ApplyAbuseData stores an external reputation result and folds it into the
// blended reputation score (external evidence outranks the behavioral
// heuristic when it is significant; both are shown to the analyst).
func (s *Store) ApplyAbuseData(ctx context.Context, ip string, result enrich.ReputationResult) error {
	abuse := result.Score
	_, err := s.Pool.Exec(ctx, `
		UPDATE sources SET
		  abuse_score = $2,
		  abuse_reports = $3,
		  abuse_checked_at = now(),
		  reputation_score = CASE WHEN $2 >= 50 THEN LEAST(98, GREATEST(reputation_score, $2)) ELSE reputation_score END,
		  listings = CASE
		    WHEN $2 >= 50 AND NOT listings::text LIKE '%"ABUSEIPDB"%'
		      THEN listings || '"ABUSEIPDB"'::jsonb
		    ELSE listings END
		WHERE ip = $1`,
		ip, abuse, result.TotalReports)
	return err
}

// SetIntegrationSync refreshes an integration card's connection state.
func (s *Store) SetIntegrationSync(ctx context.Context, key string, connected bool) error {
	if connected {
		_, err := s.Pool.Exec(ctx,
			`UPDATE integrations SET status='connected', last_sync=now(),
			 key_last4 = CASE WHEN key_last4 = '' THEN substr(md5(random()::text), 1, 4) ELSE key_last4 END
			 WHERE key = $1`, key)
		return err
	}
	_, err := s.Pool.Exec(ctx,
		`UPDATE integrations SET status='disconnected', last_sync=NULL WHERE key = $1`, key)
	return err
}
