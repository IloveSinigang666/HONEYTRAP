/** honeypot-sensor — deployable multi-protocol honeypot listener.
 *
 * Captures interactions on SSH/HTTP/FTP/MySQL, redacts credentials at the
 * edge, and reports to the manager's ingest API. Deploy ONLY on isolated lab
 * networks: the default bind is 127.0.0.1.
 */
package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"honeypot/internal/dotenv"
	"honeypot/internal/sensor"
)

func main() {
	dotenv.Load()
	cfg, err := sensor.ParseFlags(os.Args[1:])
	if err != nil {
		log.Fatalf("[sensor] config: %v", err)
	}

	type runnable struct {
		name string
		run  func() error
	}
	var runnables []runnable
	var wg sync.WaitGroup

	stop := make(chan struct{})

	startProtocol := func(proto, banner, osFP string, port int, start func(*sensor.Client) func() error) {
		if port == 0 {
			return
		}
		info := sensor.SensorInfo{
			ID:       fmt.Sprintf("live-%s-01", proto),
			Name:     fmt.Sprintf("%s-%s", cfg.Name, proto),
			Protocol: proto,
			Bind:     fmt.Sprintf("%s:%d", cfg.Host, port),
			Banner:   banner,
			OS:       osFP,
		}
		client := sensor.NewClient(cfg.ManagerURL, cfg.Token, info)
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := client.Heartbeat(); err != nil {
				log.Printf("[sensor:%s] initial heartbeat failed: %v", proto, err)
			}
			ticker := time.NewTicker(45 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					_ = client.Heartbeat()
				}
			}
		}()
		go func() {
			defer wg.Done()
			client.FlushLoop(cfg.FlushInterval, stop)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			run := start(client)
			if err := run(); err != nil {
				log.Printf("[sensor:%s] listener stopped: %v", proto, err)
			}
		}()
		log.Printf("[sensor] %s enabled on port %d", proto, port)
	}

	startProtocol("ssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "Ubuntu 22.04.4 LTS", cfg.SSHPort,
		func(c *sensor.Client) func() error { return sensor.NewSSH(cfg, c).Run })
	startProtocol("http", "nginx/1.24.0 (Ubuntu)", "Ubuntu 22.04 LTS", cfg.HTTPPort,
		func(c *sensor.Client) func() error { return sensor.NewHTTP(cfg, c).Run })
	startProtocol("ftp", "ProFTPD 1.3.8", "Rocky Linux 9", cfg.FTPPort,
		func(c *sensor.Client) func() error { return sensor.NewFTP(cfg, c).Run })
	startProtocol("mysql", "MySQL 8.0.36", "Ubuntu 22.04 LTS", cfg.MySQLPort,
		func(c *sensor.Client) func() error { return sensor.NewMySQL(cfg, c).Run })

	if len(runnables) == 0 {
		log.Printf("[sensor] no listeners enabled")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("[sensor] shutting down…")
	close(stop)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	log.Printf("[sensor] bye")
}
