package sensor

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

/** SSH honeypot: credential capture with a decoy shell whose every command is
 * captured as inert evidence. Nothing is ever executed. */

type SSHSensor struct {
	cfg    *Config
	client *Client

	mu       sync.Mutex
	sessions map[string]string // remoteAddr -> sessionID
}

var decoySSHCreds = map[string]bool{
	"admin": true, "deploy": true, "ubuntu": true,
}

func NewSSH(cfg *Config, client *Client) *SSHSensor {
	return &SSHSensor{cfg: cfg, client: client, sessions: map[string]string{}}
}

func (s *SSHSensor) sessionFor(remote string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.sessions[remote]; ok {
		return id
	}
	id := fmt.Sprintf("LIVE-%s-%d", s.cfg.ID, time.Now().UnixNano())
	s.sessions[remote] = id
	return id
}

func (s *SSHSensor) forget(remote string) {
	s.mu.Lock()
	delete(s.sessions, remote)
	s.mu.Unlock()
}

func (s *SSHSensor) Run() error {
	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.SSHPort)
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		BannerCallback: func(conn ssh.ConnMetadata) string {
			return "Ubuntu 22.04.4 LTS"
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			remote := meta.RemoteAddr().String()
			host, _, _ := net.SplitHostPort(remote)
			user := meta.User()
			session := s.sessionFor(remote)
			s.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "auth.failure",
				Summary: fmt.Sprintf("Password authentication failed for user '%s'", user),
				Fields: SanitizedFields(map[string]string{
					"method": "password", "user": user, "password": redact(string(password)),
				}),
			})
			log.Printf("[sensor:ssh] auth attempt user=%q from %s", user, host)
			if decoySSHCreds[user] {
				s.client.Enqueue(kindEvent, session, host, &Event{
					Type:    "auth.success",
					Summary: fmt.Sprintf("Accepted password for user '%s' (decoy credential)", user),
					Fields: SanitizedFields(map[string]string{
						"method": "password", "user": user, "password": redact(string(password)), "decoy": "true",
					}),
				})
				return &ssh.Permissions{}, nil // decoy login accepted
			}
			return nil, fmt.Errorf("permission denied")
		},
	}
	hostKey, err := generateHostKey()
	if err != nil {
		return err
	}
	config.AddHostKey(hostKey)

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.client.sensor.Bind = addr
	log.Printf("[sensor:ssh] listening on ssh://%s", addr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go s.serveConn(conn, config)
	}
}

func (s *SSHSensor) serveConn(conn net.Conn, config *ssh.ServerConfig) {
	remote := conn.RemoteAddr().String()
	sConn, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		// Failed handshake / rejected auth — the auth event is already recorded.
		return
	}
	defer func() {
		sConn.Close()
		s.forget(remote)
	}()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(channel, channelRequests, remote)
	}
}

func (s *SSHSensor) handleSession(channel ssh.Channel, requests <-chan *ssh.Request, remote string) {
	defer channel.Close()
	host, _, _ := net.SplitHostPort(remote)
	session := s.sessionFor(remote)
	prompt := "admin@honeypot-edge:~$ "

	for req := range requests {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "env":
			_ = req.Reply(false, nil)
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)
			s.captureCommand(session, host, payload.Command)
			if out := cannedResponse(payload.Command); out != "" {
				_, _ = fmt.Fprintf(channel, "%s\r\n", out)
			}
			time.Sleep(50 * time.Millisecond) // let the output flush before closing
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			return
		case "shell":
			_ = req.Reply(true, nil)
			_, _ = fmt.Fprintf(channel, "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\r\n\r\nLast login: %s\r\n%s", time.Now().UTC().Format(time.RFC1123), prompt)
			s.readCommandLoop(channel, session, host, prompt)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// readCommandLoop captures typed commands line by line and answers with canned
// output. Every command is recorded as evidence; none is executed.
func (s *SSHSensor) readCommandLoop(channel ssh.Channel, session, host, prompt string) {
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := channel.Read(buf)
		if err != nil || n == 0 {
			return
		}
		b := buf[0]
		switch {
		case b == '\r' || b == '\n':
			_, _ = channel.Write([]byte("\r\n"))
			cmd := strings.TrimSpace(string(line))
			line = line[:0]
			if cmd == "" {
				_, _ = channel.Write([]byte(prompt))
				continue
			}
			if cmd == "exit" || cmd == "logout" {
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
				_, _ = fmt.Fprintf(channel, "logout\r\n")
				return
			}
			s.captureCommand(session, host, cmd)
			if out := cannedResponse(cmd); out != "" {
				_, _ = fmt.Fprintf(channel, "%s\r\n", out)
			}
			_, _ = channel.Write([]byte(prompt))
		case b == 0x7f || b == 0x08:
			if len(line) > 0 {
				line = line[:len(line)-1]
				_, _ = channel.Write([]byte("\b \b"))
			}
		case b >= 0x20 && b < 0x7f:
			line = append(line, b)
			_, _ = channel.Write([]byte{b}) // echo for interactive clients
		default:
			// ignore control bytes
		}
	}
}

func (s *SSHSensor) captureCommand(session, host, cmd string) {
	s.client.Enqueue(kindEvent, session, host, &Event{
		Type:    "command.attempt",
		Summary: "Attempted command: " + cmd,
		Fields: SanitizedFields(map[string]string{
			"shell": "bash", "command": cmd, "executed": "false (evidence only)",
		}),
	})
	log.Printf("[sensor:ssh] command from %s: %q", host, cmd)
}

func cannedResponse(cmd string) string {
	switch {
	case contains(cmd, "uname"):
		return "Linux honeypot-edge 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux"
	case contains(cmd, "whoami"):
		return "admin"
	case contains(cmd, "id"):
		return "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)"
	case cmd == "ls" || strings.HasPrefix(cmd, "ls "):
		return "report.pdf  deploy.sh  notes.txt"
	case cmd == "pwd":
		return "/home/admin"
	default:
		return ""
	}
}

// generateHostKey creates a throwaway RSA host key. Real deployments persist a
// stable key so returning attackers see consistent fingerprints.
func generateHostKey() (ssh.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}
