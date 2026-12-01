package sensor

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"
)

/** MySQL honeypot: implements the 4.1 handshake, captures usernames and
 * cleartext plugin credentials, denies all queries. Passwords sent with
 * native-password auth are hashes — recorded redacted regardless. */

type MySQLSensor struct {
	cfg    *Config
	client *Client
}

func NewMySQL(cfg *Config, client *Client) *MySQLSensor {
	return &MySQLSensor{cfg: cfg, client: client}
}

var decoyMySQLUsers = map[string]bool{"admin": true, "wordpress": true}

func (m *MySQLSensor) Run() error {
	addr := fmt.Sprintf("%s:%d", m.cfg.Host, m.cfg.MySQLPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	m.client.sensor.Bind = addr
	log.Printf("[sensor:mysql] listening on mysql://%s", addr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go m.handleConn(conn)
	}
}

func (m *MySQLSensor) handleConn(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	host, _, _ := net.SplitHostPort(remote)
	session := fmt.Sprintf("LIVE-%s-%d", m.cfg.ID, time.Now().UnixNano())
	m.client.Enqueue(kindSessionStart, session, host, nil)

	// --- Initial handshake packet (protocol 10) ---
	authData := []byte{0x51, 0x7e, 0x2a, 0x33, 0x60, 0x4c, 0x58, 0x48, 0x7a, 0x6b, 0x45, 0x63, 0x5e, 0x39, 0x55, 0x6d, 0x4c, 0x30, 0x56, 0x64}
	handshake := []byte{0x0a}
	handshake = append(handshake, "8.0.36"...)
	handshake = append(handshake, 0x00)
	var connID [4]byte
	handshake = append(handshake, connID[:]...)
	handshake = append(handshake, authData[:8]...)
	handshake = append(handshake, 0x00)
	handshake = append(handshake, 0x0f, 0xa2) // capability flags lower (CLIENT_PROTOCOL_41 | CLIENT_PLUGIN_AUTH | CLIENT_SECURE_CONNECTION)
	handshake = append(handshake, 0x21)       // charset utf8_general_ci
	handshake = append(handshake, 0x02, 0x00) // status flags
	handshake = append(handshake, 0x00, 0x00) // capability flags upper
	handshake = append(handshake, byte(len(authData)+1))
	handshake = append(handshake, authData[:]...)
	handshake = append(handshake, 0x00)
	handshake = append(handshake, "mysql_native_password"...)
	handshake = append(handshake, 0x00)
	if err := writePacket(conn, 0, handshake); err != nil {
		return
	}

	// --- Handshake response ---
	payload, err := readPacket(conn)
	if err != nil {
		return
	}
	user, authResp, ok := parseHandshakeResponse41(payload)
	if !ok {
		return
	}
	_, _, _ = net.SplitHostPort(remote)
	m.client.Enqueue(kindEvent, session, host, &Event{
		Type:    "auth.failure",
		Summary: fmt.Sprintf("MySQL authentication failed for user '%s'", user),
		Fields: SanitizedFields(map[string]string{
			"user": user, "password": redact(string(authResp)), "authResponse": "hash withheld",
		}),
	})
	log.Printf("[sensor:mysql] auth attempt user=%q from %s", user, host)

	if !decoyMySQLUsers[user] {
		writeErrPacket(conn, 1, 1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: YES)", user, host))
		return
	}
	m.client.Enqueue(kindEvent, session, host, &Event{
		Type:    "auth.success",
		Summary: fmt.Sprintf("MySQL authentication succeeded for user '%s' (decoy credential)", user),
		Fields: SanitizedFields(map[string]string{"user": user, "decoy": "true"}),
	})
	if err := writeOKPacket(conn, 2); err != nil {
		return
	}

	// --- Command loop: capture queries, deny everything ---
	for {
		payload, err := readPacket(conn)
		if err != nil {
			return
		}
		if len(payload) == 0 {
			return
		}
		switch payload[0] {
		case 0x01: // COM_QUIT
			return
		case 0x0e: // COM_PING
			if err := writeOKPacket(conn, 3); err != nil {
				return
			}
		case 0x02: // COM_QUERY
			query := string(payload[1:])
			techniqueNote := ""
			if strings.Contains(strings.ToLower(query), "mysql.user") || strings.Contains(strings.ToLower(query), "load_file") || strings.Contains(strings.ToLower(query), "information_schema") {
				techniqueNote = "sensitive"
			}
			summary := "Sensitive query attempted against decoy database"
			if techniqueNote == "" {
				summary = "Query attempted against decoy database"
			}
			m.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "query.suspicious",
				Summary: summary,
				Fields: SanitizedFields(map[string]string{
					"query": query, "executed": "false (evidence only)", "note": techniqueNote,
				}),
			})
			log.Printf("[sensor:mysql] query from %s: %.80q", host, query)
			writeErrPacket(conn, 3, 1044, "42000", "Access denied for user to database 'appdb' (decoy)")
		default:
			writeErrPacket(conn, 3, 1047, "08S01", "Unknown command")
		}
	}
}

/* ------------------------ wire helpers ------------------------ */

func writePacket(conn net.Conn, seq byte, payload []byte) error {
	header := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
	if _, err := conn.Write(append(header, payload...)); err != nil {
		return err
	}
	return nil
}

func readPacket(conn net.Conn) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// parseHandshakeResponse41 extracts the username and auth response blob.
func parseHandshakeResponse41(p []byte) (user string, authResp []byte, ok bool) {
	if len(p) < 32 {
		return "", nil, false
	}
	pos := 32 // capabilities(4) + max-packet(4) + charset(1) + filler(23)
	end := len(p)
	// username
	for pos < end && p[pos] != 0x00 {
		pos++
	}
	if pos >= end {
		return "", nil, false
	}
	user = string(p[32:pos])
	pos++ // skip NUL
	// auth response: lenenc if CLIENT_PLUGIN_AUTH (1<<19) set
	caps := binary.LittleEndian.Uint32(p[0:4])
	if caps&(1<<19) != 0 && pos < end {
		authLen := int(p[pos])
		pos++
		if authLen == 254 { // 3-byte lenenc edge
			if pos+3 > end {
				return user, nil, true
			}
			authLen = int(p[pos]) | int(p[pos+1])<<8 | int(p[pos+2])<<16
			pos += 3
		}
		if pos+authLen > end {
			authLen = end - pos
		}
		authResp = p[pos : pos+authLen]
		pos += authLen
	}
	return user, authResp, true
}

func writeOKPacket(conn net.Conn, seq byte) error {
	ok := []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	return writePacket(conn, seq, ok)
}

func writeErrPacket(conn net.Conn, seq byte, code uint16, sqlState, msg string) error {
	errPacket := []byte{0xFF, byte(code), byte(code >> 8), '#'}
	errPacket = append(errPacket, sqlState...)
	errPacket = append(errPacket, msg...)
	return writePacket(conn, seq, errPacket)
}
