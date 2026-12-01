package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"honeypot/internal/auth"
	"honeypot/internal/bus"
	"honeypot/internal/ingest"
	"honeypot/internal/store"
	"honeypot/internal/ws"
)

/** Auth flow integration test — requires the compose Postgres (localhost:5437). */

func testStore(t *testing.T) *store.Store {
	t.Helper()
	if os.Getenv("HG_TEST_DB") == "" {
		t.Skip("set HG_TEST_DB=1 to run DB-backed tests (docker compose up db)")
	}
	dsn := "postgres://honeypot:honeypot@localhost:5437/honeypot?sslmode=disable"
	st, err := store.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(st.Close)
	return st
}

func newTestServer(t *testing.T) *httptest.Server {
	st := testStore(t)
	authSvc := auth.NewService(st.Pool, "test-secret")
	if err := authSvc.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := authSvc.EnsureDefaultUser(t.Context(), "testadmin", "test-password"); err != nil {
		t.Fatal(err)
	}
	handler := New(st, ws.NewHub(), ingest.New(st, bus.NewMemory()), "test-ingest-token", authSvc)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func login(t *testing.T, srv *httptest.Server, username, password string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	resp, err := http.Post(srv.URL+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestLoginFlow(t *testing.T) {
	srv := newTestServer(t)

	// 1) Wrong credentials → 401
	code, _ := login(t, srv, "testadmin", "wrong-password")
	if code != 401 {
		t.Fatalf("expected 401 for bad credentials, got %d", code)
	}

	// 2) Protected endpoint without token → 401
	resp, _ := http.Get(srv.URL + "/api/sessions?pageSize=1")
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3) Correct credentials → token
	code, body := login(t, srv, "testadmin", "test-password")
	if code != 200 {
		t.Fatalf("expected 200 for valid login, got %d: %v", code, body)
	}
	token, _ := body["token"].(string)
	if token == "" {
		t.Fatalf("expected token in login response: %v", body)
	}
	if _, ok := body["expiresAt"]; !ok {
		t.Fatalf("expected expiresAt in login response")
	}

	// 4) Protected endpoint with token → 200
	req, _ := http.NewRequest("GET", srv.URL+"/api/overview?range=24h", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 with token, got %d", resp.StatusCode)
	}

	// 5) Tampered token → 401
	req.Header.Set("Authorization", "Bearer "+token+"x")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 for tampered token, got %d", resp.StatusCode)
	}

	// 6) Login rate limit — 11 rapid attempts from the same IP → 429 eventually
	var lastCode int
	for i := 0; i < 12; i++ {
		lastCode, _ = login(t, srv, "nobody", "bad")
	}
	if lastCode != 429 {
		t.Fatalf("expected 429 after repeated failed logins, got %d", lastCode)
	}
	_ = time.Now
}
