// Package enrich provides external telemetry enrichment: MaxMind GeoLite2
// geolocation/ASN (local mmdb, refreshed weekly) and optional AbuseIPDB
// reputation when an API key is configured.
package enrich

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/geoip2-golang"
)

const (
	downloadBase  = "https://download.maxmind.com/app/geoip_download"
	refreshPeriod = 7 * 24 * time.Hour
)

type MaxMind struct {
	LicenseKey string
	Dir        string

	cityReader *geoip2.Reader
	asnReader  *geoip2.Reader
}

type LookupResult struct {
	Country     string
	CountryCode string
	City        string
	Latitude    float64
	Longitude   float64
	ASN         string
	ISP         string
}

func NewMaxMind(licenseKey, dir string) *MaxMind {
	return &MaxMind{LicenseKey: licenseKey, Dir: dir}
}

func (m *MaxMind) Ready() bool {
	return m.cityReader != nil
}

// EnsureDatabase downloads/refreshes the GeoLite2 mmdb files if missing or
// stale, then opens readers. Safe to call repeatedly (worker cadence).
func (m *MaxMind) EnsureDatabase(ctx context.Context) error {
	if err := os.MkdirAll(m.Dir, 0o755); err != nil {
		return err
	}
	for _, edition := range []string{"GeoLite2-City", "GeoLite2-ASN"} {
		path := filepath.Join(m.Dir, edition+".mmdb")
		if freshEnough(path) {
			continue
		}
		if err := m.downloadEdition(ctx, edition, path); err != nil {
			return fmt.Errorf("download %s: %w", edition, err)
		}
		log.Printf("[enrich] %s database updated", edition)
	}
	if m.cityReader == nil {
		city, err := geoip2.Open(filepath.Join(m.Dir, "GeoLite2-City.mmdb"))
		if err != nil {
			return err
		}
		m.cityReader = city
	}
	if m.asnReader == nil {
		asn, err := geoip2.Open(filepath.Join(m.Dir, "GeoLite2-ASN.mmdb"))
		if err != nil {
			return err
		}
		m.asnReader = asn
	}
	return nil
}

func freshEnough(path string) bool {
	info, err := os.Stat(path)
	return err == nil && time.Since(info.ModTime()) < refreshPeriod
}

// downloadEdition fetches the edition tarball and extracts the .mmdb.
func (m *MaxMind) downloadEdition(ctx context.Context, edition, destPath string) error {
	url := fmt.Sprintf("%s?edition_id=%s&license_key=%s&suffix=tar.gz", downloadBase, edition, m.LicenseKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()
	tarReader := tar.NewReader(gz)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			return fmt.Errorf("no .mmdb found in %s archive", edition)
		}
		if err != nil {
			return err
		}
		if strings.HasSuffix(header.Name, ".mmdb") {
			out, err := os.CreateTemp(filepath.Dir(destPath), ".mmdb-*")
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tarReader); err != nil {
				out.Close()
				os.Remove(out.Name())
				return err
			}
			out.Close()
			// Atomic-ish swap so readers never see a partial file.
			if err := os.Rename(out.Name(), destPath); err != nil {
				os.Remove(out.Name())
				return err
			}
			// Drop any stale open readers so they reopen against the new file.
			if m.cityReader != nil && strings.Contains(destPath, "City") {
				m.cityReader.Close()
				m.cityReader = nil
			}
			if m.asnReader != nil && strings.Contains(destPath, "ASN") {
				m.asnReader.Close()
				m.asnReader = nil
			}
			return nil
		}
	}
}

// Lookup returns geo/ASN data for an IP, or ok=false for private/unresolvable.
func (m *MaxMind) Lookup(ip string) (LookupResult, bool) {
	if m.cityReader == nil {
		return LookupResult{}, false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() {
		return LookupResult{}, false
	}
	record, err := m.cityReader.City(parsed)
	if err != nil {
		return LookupResult{}, false
	}
	result := LookupResult{
		Country:     record.Country.Names["en"],
		CountryCode: record.Country.IsoCode,
		City:        record.City.Names["en"],
		Latitude:    float64(record.Location.Latitude),
		Longitude:   float64(record.Location.Longitude),
	}
	if result.Country == "" {
		return LookupResult{}, false
	}
	if m.asnReader != nil {
		if asn, err := m.asnReader.ASN(parsed); err == nil {
			result.ASN = fmt.Sprintf("AS%d", asn.AutonomousSystemNumber)
			result.ISP = asn.AutonomousSystemOrganization
		}
	}
	return result, true
}
