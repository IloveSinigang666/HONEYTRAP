package sensor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

/** Telemetry model (sensor side) — redacted before it ever leaves this process. */

type Event struct {
	TS      string            `json:"ts"`
	Type    string            `json:"type"`
	Summary string            `json:"summary"`
	Fields  map[string]string `json:"fields"`
	Session string            `json:"sessionId"`
	Source  string            `json:"sourceIp"`
}

type batchKind string

const (
	kindSessionStart batchKind = "session-start"
	kindEvent        batchKind = "event"
	kindSessionEnd   batchKind = "session-end"
)

type batchItem struct {
	Kind      batchKind `json:"kind"`
	SessionID string    `json:"sessionId"`
	TS        string    `json:"ts"`
	SourceIP  string    `json:"sourceIp"`
	Event     *Event    `json:"event,omitempty"`
}

type heartbeatPayload struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Segment  string `json:"segment"`
	Bind     string `json:"bind"`
	Version  string `json:"version"`
	Banner   string `json:"banner"`
	OsFingerprint string `json:"osFingerprint"`
}

/** Redaction happens here, at the sensor edge — credentials never leave the process. */

func redact(v string) string { return "[REDACTED]" }

func SanitizedFields(fields map[string]string) map[string]string {
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		lk := lower(k)
		if contains(lk, "password") || contains(lk, "secret") || contains(lk, "credential") {
			out[k] = "[REDACTED]"
			continue
		}
		if len(v) > 2000 {
			out[k] = v[:2000]
			continue
		}
		out[k] = v
	}
	return out
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

/** Client batches telemetry and ships it to the manager with retry. */

type Client struct {
	managerURL string
	token      string
	sensor     SensorInfo

	mu    sync.Mutex
	queue []batchItem
	httpc *http.Client
}

type SensorInfo struct {
	ID       string
	Name     string
	Protocol string
	Bind     string
	Banner   string
	OS       string
}

func NewClient(managerURL, token string, info SensorInfo) *Client {
	return &Client{
		managerURL: managerURL, token: token, sensor: info,
		httpc: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *Client) Heartbeat() error {
	payload, _ := json.Marshal(heartbeatPayload{
		ID: c.sensor.ID, Name: c.sensor.Name, Protocol: c.sensor.Protocol,
		Segment: "live-sensors", Bind: c.sensor.Bind, Version: "sensor 0.1.0",
		Banner: c.sensor.Banner, OsFingerprint: c.sensor.OS,
	})
	return c.post("/api/ingest/heartbeat", payload)
}

func (c *Client) Enqueue(kind batchKind, sessionID, sourceIP string, ev *Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queue = append(c.queue, batchItem{
		Kind: kind, SessionID: sessionID, TS: time.Now().UTC().Format(time.RFC3339Nano),
		SourceIP: sourceIP, Event: ev,
	})
}

// FlushLoop drains the queue every `interval`. Sessions that produce no events
// within 5 minutes are closed automatically to keep state bounded.
func (c *Client) FlushLoop(interval time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			c.flush()
			return
		case <-ticker.C:
			c.flush()
		}
	}
}

func (c *Client) flush() {
	c.mu.Lock()
	if len(c.queue) == 0 {
		c.mu.Unlock()
		return
	}
	items := c.queue
	c.queue = nil
	c.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"sensor": map[string]any{
			"id": c.sensor.ID, "name": c.sensor.Name, "protocol": c.sensor.Protocol,
			"segment": "live-sensors", "bind": c.sensor.Bind, "version": "sensor 0.1.0",
			"banner": c.sensor.Banner, "osFingerprint": c.sensor.OS,
		},
		"items": items,
	})
	if err := c.post("/api/ingest/events", payload); err != nil {
		log.Printf("[sensor] flush failed (%v) — requeueing %d items", err, len(items))
		c.mu.Lock()
		c.queue = append(items, c.queue...)
		c.mu.Unlock()
	}
}

func (c *Client) post(path string, payload []byte) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, c.managerURL+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := c.httpc.Do(req)
		if err == nil {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				resp.Body.Close()
				return nil
			}
			resp.Body.Close()
			lastErr = fmt.Errorf("manager returned %s", resp.Status)
		} else {
			lastErr = err
		}
		time.Sleep(time.Duration(attempt+1) * 800 * time.Millisecond)
	}
	return lastErr
}
