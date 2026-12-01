package sensor

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

/** FTP honeypot: captures credential and file-transfer attempts over the
 * control channel, serves a static directory listing via passive mode. */

type FTPSensor struct {
	cfg    *Config
	client *Client
}

func NewFTP(cfg *Config, client *Client) *FTPSensor { return &FTPSensor{cfg: cfg, client: client} }

func (f *FTPSensor) Run() error {
	addr := fmt.Sprintf("%s:%d", f.cfg.Host, f.cfg.FTPPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	f.client.sensor.Bind = addr
	log.Printf("[sensor:ftp] listening on ftp://%s", addr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go f.handleConn(conn)
	}
}

func (f *FTPSensor) handleConn(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	host, _, _ := net.SplitHostPort(remote)
	session := fmt.Sprintf("LIVE-%s-%d", f.cfg.ID, time.Now().UnixNano())
	sessionOpen := false
	open := func() {
		if !sessionOpen {
			f.client.Enqueue(kindSessionStart, session, host, nil)
			sessionOpen = true
		}
	}
	writeLine := func(line string) { _, _ = fmt.Fprintf(conn, "%s\r\n", line) }

	writeLine("220 ProFTPD 1.3.8 Server (honeypot-lab) [::ffff:127.0.0.1]")

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 4096)
	var lastUser string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		cmd, arg := splitFTP(line)
		open()
		switch strings.ToUpper(cmd) {
		case "USER":
			lastUser = arg
			writeLine(fmt.Sprintf("331 Password required for %s", arg))
		case "PASS":
			sanitize := SanitizedFields(map[string]string{"user": lastUser, "password": redact(arg)})
			if strings.EqualFold(lastUser, "anonymous") || strings.EqualFold(lastUser, "ftp") {
				f.client.Enqueue(kindEvent, session, host, &Event{
					Type:    "auth.anonymous",
					Summary: "ANONYMOUS login attempt against FTP service",
					Fields:  sanitize,
				})
				writeLine("230 Anonymous access granted (decoy)")
				log.Printf("[sensor:ftp] anonymous login from %s", host)
			} else {
				f.client.Enqueue(kindEvent, session, host, &Event{
					Type:    "auth.failure",
					Summary: fmt.Sprintf("FTP authentication failed for user '%s'", lastUser),
					Fields:  sanitize,
				})
				writeLine("530 Login incorrect")
			}
		case "SYST":
			writeLine("215 UNIX Type: L8")
		case "FEAT":
			writeLine("211-Features:")
			writeLine(" PASV")
			writeLine("211 End")
		case "PWD":
			writeLine(`257 "/" is the current directory`)
		case "TYPE":
			writeLine("200 Type set")
		case "CWD":
			f.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "ftp.command",
				Summary: fmt.Sprintf("FTP command issued: CWD %s", arg),
				Fields:  SanitizedFields(map[string]string{"command": "CWD " + arg, "executed": "false (evidence only)"}),
			})
			writeLine("250 CWD command successful")
		case "PASV":
			data, reply, err := f.enterPassive()
			if err != nil {
				writeLine("425 Cannot open passive connection")
				continue
			}
			go f.serveList(data, session, host, 5*time.Second)
			writeLine(reply)
		case "LIST", "NLST":
			f.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "ftp.command",
				Summary: fmt.Sprintf("FTP command issued: %s", line),
				Fields:  SanitizedFields(map[string]string{"command": line, "executed": "false (evidence only)"}),
			})
			writeLine("150 Opening data connection")
			time.Sleep(300 * time.Millisecond) // allow passive data accept
			writeLine("226 Transfer complete")
		case "RETR":
			f.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "ftp.command",
				Summary: fmt.Sprintf("FTP download attempt: RETR %s", arg),
				Fields:  SanitizedFields(map[string]string{"command": line, "executed": "false (evidence only)"}),
			})
			writeLine("550 Permission denied")
		case "STOR":
			f.client.Enqueue(kindEvent, session, host, &Event{
				Type:    "file.upload.attempt",
				Summary: fmt.Sprintf("Attempted file upload: STOR %s", arg),
				Fields:  SanitizedFields(map[string]string{"command": line, "executed": "false (evidence only)"}),
			})
			writeLine("553 Could not create file")
		case "MKD", "RMD", "DELE":
			writeLine("550 Permission denied")
		case "QUIT":
			writeLine("221 Goodbye")
			return
		default:
			writeLine("500 Command not understood")
		}
	}
}

// enterPassive opens an ephemeral data listener and returns it with the
// PASV reply line for the control channel.
func (f *FTPSensor) enterPassive() (net.Listener, string, error) {
	data, err := net.Listen("tcp", f.cfg.Host+":0")
	if err != nil {
		return nil, "", err
	}
	port := data.Addr().(*net.TCPAddr).Port
	host := f.cfg.Host
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	octets := strings.Split(host, ".")
	if len(octets) != 4 {
		data.Close()
		return nil, "", fmt.Errorf("passive mode requires an IPv4 bind address")
	}
	p1, p2 := port/256, port%256
	reply := fmt.Sprintf("227 Entering Passive Mode (%s,%s,%s,%s,%d,%d)",
		octets[0], octets[1], octets[2], octets[3], p1, p2)
	return data, reply, nil
}

// serveList accepts one passive connection and writes a static listing.
func (f *FTPSensor) serveList(data net.Listener, session, host string, timeout time.Duration) {
	defer data.Close()
	go func() {
		<-time.After(timeout)
		data.Close() // nobody connected within the window
	}()
	conn, err := data.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	listing := strings.Join([]string{
		"total 32",
		"-rw-r--r--  1 admin admin  4096 Jan 12 09:14 report.pdf",
		"-rwxr-xr-x  1 admin admin   512 Jan 12 09:14 deploy.sh",
		"-rw-r--r--  1 admin admin  1204 Jan 12 09:14 notes.txt",
		"drwxr-xr-x  2 admin admin  4096 Jan 12 09:14 pub",
		"drwxr-xr-x  3 admin admin  4096 Jan 12 09:14 upload",
	}, "\r\n")
	_, _ = conn.Write([]byte(listing + "\r\n"))
	f.client.Enqueue(kindEvent, session, host, &Event{
		Type:    "ftp.command",
		Summary: "Directory listing served (static decoy content)",
		Fields:  SanitizedFields(map[string]string{"command": "LIST", "executed": "false (evidence only)"}),
	})
}

func splitFTP(line string) (cmd, arg string) {
	parts := strings.SplitN(line, " ", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.TrimSpace(parts[1])
}
