package sensor

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

/** End-to-end sensor tests: real listeners on ephemeral ports, real clients,
 * telemetry captured against a fake manager. Verifies capture behavior and
 * that credentials are redacted before leaving the sensor process. */

type fakeManager struct {
	mu      sync.Mutex
	bodies  []map[string]any
	got     chan struct{}
	seen    int
}

func (m *fakeManager) waitItems(t *testing.T, min int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := m.seen
		m.mu.Unlock()
		if n >= min {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.bodies
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d ingested items (got %d)", min, m.count())
	return nil
}

func (m *fakeManager) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seen
}

func newFakeManager(t *testing.T) (*fakeManager, *httptest.Server) {
	m := &fakeManager{got: make(chan struct{}, 64)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(401)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		if items, ok := body["items"].([]any); ok {
			m.seen += len(items)
		}
		if _, ok := body["sensor"]; ok && body["items"] == nil {
			m.seen++
		}
		m.bodies = append(m.bodies, body)
		m.mu.Unlock()
		w.WriteHeader(200)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// waitForListener polls until the sensor has bound its port.
func waitForListener(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("listener on port %d never came up", port)
}

func allItems(t *testing.T, m *fakeManager) []map[string]any {
	items := []map[string]any{}
	for _, body := range m.waitItems(t, 1) {
		if list, ok := body["items"].([]any); ok {
			for _, it := range list {
				if im, ok := it.(map[string]any); ok {
					items = append(items, im)
				}
			}
		}
	}
	return items
}

func eventTypes(items []map[string]any) []string {
	out := []string{}
	for _, it := range items {
		if ev, ok := it["event"].(map[string]any); ok {
			out = append(out, fmt.Sprint(ev["type"]))
		}
	}
	return out
}

func findEvent(items []map[string]any, typ string) map[string]any {
	for _, it := range items {
		if ev, ok := it["event"].(map[string]any); ok && fmt.Sprint(ev["type"]) == typ {
			return ev
		}
	}
	return nil
}

/* ----------------------------- HTTP ----------------------------- */

func TestHTTPSensorCapturesRequests(t *testing.T) {
	m, srv := newFakeManager(t)
	cfg := &Config{ManagerURL: srv.URL, Token: "test-token", ID: "live-http-01", Name: "lab-http", Host: "127.0.0.1", FlushInterval: 60 * time.Millisecond}
	port := freePort(t)
	cfg.HTTPPort = port
	client := NewClient(srv.URL, "test-token", SensorInfo{ID: cfg.ID, Name: cfg.Name, Protocol: "http"})
	go NewHTTP(cfg, client).Run()
	stop := make(chan struct{})
	go client.FlushLoop(60*time.Millisecond, stop)
	t.Cleanup(func() { close(stop) })
	waitForListener(t, port)

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	http.Get(fmt.Sprintf("http://127.0.0.1:%d/.env", port))
	resp.Body.Close()
	http.Get(fmt.Sprintf("http://127.0.0.1:%d/search?q=1%%27%%20OR%%201=1--", port))
	resp.Body.Close()

	items := allItems(t, m)
	types := strings.Join(eventTypes(items), ",")
	if !strings.Contains(types, "http.request") {
		t.Fatalf("expected http.request events, got: %s", types)
	}
	if !strings.Contains(types, "sqli.attempt") {
		t.Fatalf("expected sqli.attempt detection, got: %s", types)
	}
	if ev := findEvent(items, "http.request"); ev != nil {
		fields := ev["fields"].(map[string]any)
		if fields["password"] != nil {
			t.Fatalf("unexpected password field on http event")
		}
	}
}

/* ----------------------------- FTP ------------------------------ */

func TestFTPSensorCapturesAnonymousLogin(t *testing.T) {
	m, srv := newFakeManager(t)
	cfg := &Config{ManagerURL: srv.URL, Token: "test-token", ID: "live-ftp-01", Name: "lab-ftp", Host: "127.0.0.1", FlushInterval: 60 * time.Millisecond}
	port := freePort(t)
	cfg.FTPPort = port
	client := NewClient(srv.URL, "test-token", SensorInfo{ID: cfg.ID, Name: cfg.Name, Protocol: "ftp"})
	go NewFTP(cfg, client).Run()
	stop := make(chan struct{})
	go client.FlushLoop(60*time.Millisecond, stop)
	t.Cleanup(func() { close(stop) })

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	readLine := func() string {
		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		return string(buf[:n])
	}
	readLine() // greeting
	fmt.Fprintf(conn, "USER anonymous\r\n")
	readLine()
	fmt.Fprintf(conn, "PASS guest@example.com\r\n")
	readLine()
	fmt.Fprintf(conn, "SYST\r\n")
	readLine()
	time.Sleep(200 * time.Millisecond)

	items := allItems(t, m)
	types := strings.Join(eventTypes(items), ",")
	if !strings.Contains(types, "auth.anonymous") {
		t.Fatalf("expected auth.anonymous, got: %s", types)
	}
	ev := findEvent(items, "auth.anonymous")
	fields := ev["fields"].(map[string]any)
	if fmt.Sprint(fields["password"]) != "[REDACTED]" {
		t.Fatalf("FTP password not redacted at edge: %v", fields["password"])
	}
}

/* ---------------------------- MySQL ----------------------------- */

func TestMySQLSensorCapturesAuth(t *testing.T) {
	m, srv := newFakeManager(t)
	cfg := &Config{ManagerURL: srv.URL, Token: "test-token", ID: "live-mysql-01", Name: "lab-mysql", Host: "127.0.0.1", FlushInterval: 60 * time.Millisecond}
	port := freePort(t)
	cfg.MySQLPort = port
	client := NewClient(srv.URL, "test-token", SensorInfo{ID: cfg.ID, Name: cfg.Name, Protocol: "mysql"})
	go NewMySQL(cfg, client).Run()
	stop := make(chan struct{})
	go client.FlushLoop(60*time.Millisecond, stop)
	t.Cleanup(func() { close(stop) })

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// read handshake
	hs, err := readPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) == 0 || hs[0] != 0x0a {
		t.Fatalf("expected protocol 10 handshake, got %v", hs)
	}
	// build HandshakeResponse41 for user 'root'
	resp := []byte{0x85, 0xa2, 0x0f, 0x00} // caps incl. PLUGIN_AUTH
	resp = append(resp, 0x00, 0x00, 0x00, 0x40)
	resp = append(resp, 0x21)
	resp = append(resp, make([]byte, 23)...)
	resp = append(resp, []byte("root")...)
	resp = append(resp, 0x00)
	resp = append(resp, 20) // lenenc auth-response length
	resp = append(resp, make([]byte, 20)...)
	resp = append(resp, []byte("mysql_native_password")...)
	resp = append(resp, 0x00)
	if err := writePacket(conn, 1, resp); err != nil {
		t.Fatal(err)
	}
	errPkt, err := readPacket(conn)
	if err != nil {
		t.Fatal(err)
	}
	if errPkt[0] != 0xFF {
		t.Fatalf("expected ERR for non-decoy user, got %v", errPkt[0])
	}
	time.Sleep(200 * time.Millisecond)

	items := allItems(t, m)
	ev := findEvent(items, "auth.failure")
	if ev == nil {
		t.Fatalf("expected auth.failure, got: %s", strings.Join(eventTypes(items), ","))
	}
	fields := ev["fields"].(map[string]any)
	if fmt.Sprint(fields["user"]) != "root" {
		t.Fatalf("expected username captured, got: %v", fields)
	}
	if fmt.Sprint(fields["password"]) != "[REDACTED]" {
		t.Fatalf("MySQL auth material not redacted at edge: %v", fields["password"])
	}
}

/* ----------------------------- SSH ------------------------------ */

func TestSSHSensorCapturesAuthAndCommands(t *testing.T) {
	m, srv := newFakeManager(t)
	cfg := &Config{ManagerURL: srv.URL, Token: "test-token", ID: "live-ssh-01", Name: "lab-ssh", Host: "127.0.0.1", FlushInterval: 60 * time.Millisecond}
	port := freePort(t)
	cfg.SSHPort = port
	client := NewClient(srv.URL, "test-token", SensorInfo{ID: cfg.ID, Name: cfg.Name, Protocol: "ssh"})
	go NewSSH(cfg, client).Run()
	stop := make(chan struct{})
	go client.FlushLoop(60*time.Millisecond, stop)
	t.Cleanup(func() { close(stop) })
	waitForListener(t, port)

	// 1) failed password attempt for 'root'
	failed, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err == nil {
		failed.Close()
		t.Fatalf("expected auth failure for non-decoy user")
	}

	// 2) decoy login for 'admin' + shell command capture
	sshClient, err := ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &ssh.ClientConfig{
		User:            "admin",
		Auth:            []ssh.AuthMethod{ssh.Password("correct-horse")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("decoy login failed: %v", err)
	}
	defer sshClient.Close()
	sess, err := sshClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	output, err := sess.CombinedOutput("uname -a")
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	if !strings.Contains(string(output), "Linux honeypot-edge") {
		t.Fatalf("expected canned uname output, got: %q", string(output))
	}
	time.Sleep(300 * time.Millisecond)

	items := allItems(t, m)
	types := strings.Join(eventTypes(items), ",")
	if !strings.Contains(types, "auth.failure") {
		t.Fatalf("expected auth.failure, got: %s", types)
	}
	if !strings.Contains(types, "auth.success") {
		t.Fatalf("expected auth.success (decoy), got: %s", types)
	}
	cmdEv := findEvent(items, "command.attempt")
	if cmdEv == nil {
		t.Fatalf("expected command.attempt, got: %s", types)
	}
	fields := cmdEv["fields"].(map[string]any)
	if !strings.Contains(fmt.Sprint(fields["command"]), "uname") {
		t.Fatalf("expected captured command, got: %v", fields)
	}
	if fmt.Sprint(fields["executed"]) != "false (evidence only)" {
		t.Fatalf("command must be marked evidence-only: %v", fields)
	}
	// The attempted root password must never appear anywhere in the batch payloads.
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, body := range m.bodies {
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), "hunter2") {
			t.Fatalf("plaintext password leaked to manager: %s", raw)
		}
	}
}
