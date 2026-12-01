package sensor

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

/** HTTP honeypot: captures requests, serves static decoys, executes nothing. */

type HTTPSensor struct {
	cfg    *Config
	client *Client
}

func NewHTTP(cfg *Config, client *Client) *HTTPSensor { return &HTTPSensor{cfg: cfg, client: client} }

func (h *HTTPSensor) sessionID(remote string) string {
	return fmt.Sprintf("LIVE-%s-%d", h.cfg.ID, time.Now().UnixNano())
}

func (h *HTTPSensor) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		remote, _, _ := net.SplitHostPort(r.RemoteAddr)
		if remote == "" {
			remote = r.RemoteAddr
		}
		session := h.sessionID(remote)
		h.client.Enqueue(kindSessionStart, session, remote, nil)

		path := r.URL.Path
		query := r.URL.RawQuery
		ua := r.UserAgent()

		sensitive := strings.Contains(path, ".env") || strings.Contains(path, ".git") ||
			strings.Contains(path, "phpinfo") || strings.Contains(path, "actuator") ||
			strings.Contains(path, "shadow") || strings.Contains(path, "heapdump")

		// Threat-pattern detection (inert — patterns are recorded, never evaluated)
		if query != "" {
			decoded, _ := url.QueryUnescape(query)
			lq := lower(decoded + " " + query)
			for _, marker := range []string{"union select", "or 1=1", "sleep(", "drop table", "information_schema"} {
				if contains(lq, marker) {
					h.client.Enqueue(kindEvent, session, remote, &Event{
						Type:    "sqli.attempt",
						Summary: fmt.Sprintf("SQL injection pattern detected in query string for %s", path),
						Fields:  SanitizedFields(map[string]string{"path": path, "method": r.Method, "userAgent": ua}),
					})
					break
				}
			}
			if contains(query, "..") || contains(lower(query), "etc/passwd") || contains(lower(query), "win.ini") {
				h.client.Enqueue(kindEvent, session, remote, &Event{
					Type:    "path.traversal.attempt",
					Summary: fmt.Sprintf("Path traversal pattern targeting %s", path),
					Fields:  SanitizedFields(map[string]string{"path": path + "?" + query, "userAgent": ua}),
				})
			}
			if contains(lq, "<script") || contains(lq, "onerror=") {
				h.client.Enqueue(kindEvent, session, remote, &Event{
					Type:    "xss.attempt",
					Summary: fmt.Sprintf("Script injection pattern detected in request for %s", path),
					Fields:  SanitizedFields(map[string]string{"path": path, "userAgent": ua}),
				})
			}
		}

		// Decoy response — static content only, nothing dynamic is executed
		w.Header().Set("Server", "nginx/1.24.0 (Ubuntu)")
		switch {
		case sensitive:
			w.WriteHeader(http.StatusForbidden)
			h.client.Enqueue(kindEvent, session, remote, &Event{
				Type:    "http.request",
				Summary: fmt.Sprintf("GET %s → 403", path),
				Fields:  SanitizedFields(map[string]string{"method": r.Method, "path": path, "status": "403", "userAgent": ua}),
			})
		case path == "/" || path == "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(decoyIndexHTML))
			h.client.Enqueue(kindEvent, session, remote, &Event{
				Type:    "http.request",
				Summary: fmt.Sprintf("GET %s → 200", path),
				Fields:  SanitizedFields(map[string]string{"method": r.Method, "path": path, "status": "200", "userAgent": ua}),
			})
		default:
			http.NotFound(w, r)
			h.client.Enqueue(kindEvent, session, remote, &Event{
				Type:    "http.request",
				Summary: fmt.Sprintf("%s %s → 404", methodOr(r.Method), path),
				Fields:  SanitizedFields(map[string]string{"method": r.Method, "path": path, "status": "404", "userAgent": ua}),
			})
		}

		_ = start // latency intentionally not persisted in prototype
		log.Printf("[sensor:http] %s %s from %s", methodOr(r.Method), path, remote)
	})
}

func methodOr(m string) string {
	if m == "" {
		return "GET"
	}
	return m
}

func (h *HTTPSensor) Run() error {
	addr := fmt.Sprintf("%s:%d", h.cfg.Host, h.cfg.HTTPPort)
	srv := &http.Server{
		Addr:              addr,
		Handler:           h.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	h.client.sensor.Bind = addr
	log.Printf("[sensor:http] listening on http://%s", addr)
	return srv.ListenAndServe()
}

const decoyIndexHTML = `<!doctype html><html><head><title>Under construction</title></head>
<body><h1>Company Portal</h1><p>This service is temporarily unavailable for maintenance.</p></body></html>`
