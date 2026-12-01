package store

import (
	"context"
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
