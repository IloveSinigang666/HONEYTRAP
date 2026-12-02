// Package sensor implements the deployable honeypot listeners: SSH, HTTP, FTP
// and MySQL. Sensors capture interactions, redact credentials at the edge, and
// report to the manager over the token-authenticated ingest API. They never
// execute anything they capture.
package sensor

import (
	"flag"
	"fmt"
	"time"
)

type Config struct {
	ManagerURL string
	Token      string
	ID         string
	Name       string
	Host       string // bind address; default 127.0.0.1 for safety
	SSHPort    int
	HTTPPort   int
	FTPPort    int
	MySQLPort  int
	EnableSSH  bool
	EnableHTTP bool
	EnableFTP  bool
	EnableMySQL bool
	FlushInterval time.Duration
}

func ParseFlags(args []string) (*Config, error) {
	cfg := &Config{FlushInterval: 700 * time.Millisecond}
	fs := flag.NewFlagSet("honeypot-sensor", flag.ContinueOnError)
	fs.StringVar(&cfg.ManagerURL, "manager", "http://localhost:8088", "manager base URL")
	fs.StringVar(&cfg.Token, "token", "dev-ingest-token", "ingest token")
	fs.StringVar(&cfg.ID, "id", "live-sensor-01", "sensor id (live-<protocol>-NN)")
	fs.StringVar(&cfg.Name, "name", "lab-sensor-01", "display name")
	fs.StringVar(&cfg.Host, "host", "127.0.0.1", "bind address (use 0.0.0.0 only in an isolated lab)")
	fs.IntVar(&cfg.SSHPort, "ssh-port", 2222, "SSH listener port (0 = disabled)")
	fs.IntVar(&cfg.HTTPPort, "http-port", 8082, "HTTP listener port (0 = disabled)")
	fs.IntVar(&cfg.FTPPort, "ftp-port", 2121, "FTP listener port (0 = disabled)")
	fs.IntVar(&cfg.MySQLPort, "mysql-port", 3336, "MySQL listener port (0 = disabled)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if cfg.Host == "0.0.0.0" {
		// Allowed, but flagged loudly — sensors must live on isolated networks.
		fmt.Println("[sensor] WARNING: binding 0.0.0.0 — ensure this host is on an isolated lab network with no route to production.")
	}
	if cfg.ManagerURL == "" || cfg.Token == "" {
		return nil, fmt.Errorf("manager URL and token are required")
	}
	return cfg, nil
}
