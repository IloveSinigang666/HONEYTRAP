package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"honeypot/internal/ingest"
)

// ingestAuth guards the sensor ingest endpoints with a shared bearer token.
func (s *Server) ingestAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) || !subtleEqual(strings.TrimPrefix(auth, prefix), s.ingestToken) {
			writeErr(w, 401, "invalid ingest token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func subtleEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func (s *Server) handleIngestHeartbeat(w http.ResponseWriter, r *http.Request) {
	var info ingest.SensorInfo
	if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if err := s.ingest.Heartbeat(r.Context(), info); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleIngestEvents(w http.ResponseWriter, r *http.Request) {
	var batch ingest.Batch
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	n, err := s.ingest.Events(r.Context(), batch)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "processed": n})
}
