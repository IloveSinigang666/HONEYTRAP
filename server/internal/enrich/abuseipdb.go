package enrich

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

/** AbuseIPDB reputation enrichment.
 *
 * Free tier: 1,000 checks/day. A persistent quota file keeps the worker
 * honest across restarts; checks are paced at 1/sec. If no key is configured
 * the worker simply skips this stage and behavioral scoring remains.
 */

type AbuseIPDB struct {
	APIKey string
	Dir    string // quota file directory

	client *http.Client
	mu     sync.Mutex
	used   int
	day    string
}

const abuseQuotaFile = "abuseipdb-quota.json"
const abuseDailyLimit = 900 // headroom under the 1,000/day free tier

func NewAbuseIPDB(apiKey, dir string) *AbuseIPDB {
	a := &AbuseIPDB{APIKey: apiKey, Dir: dir, client: &http.Client{Timeout: 10 * time.Second}}
	a.loadQuota()
	return a
}

type ReputationResult struct {
	Score       int64 // 0-100 abuse confidence
	TotalReports int64
	LastReported string
}

type abuseResponse struct {
	Data struct {
		AbuseConfidenceScore int64  `json:"abuseConfidenceScore"`
		TotalReports         int64  `json:"totalReports"`
		LastReportedAt       string `json:"lastReportedAt"`
	} `json:"data"`
}

func (a *AbuseIPDB) Enabled() bool { return a != nil && a.APIKey != "" }

func (a *AbuseIPDB) loadQuota() {
	raw, err := os.ReadFile(filepath.Join(a.Dir, abuseQuotaFile))
	if err != nil {
		return
	}
	var q struct {
		Day  string `json:"day"`
		Used int    `json:"used"`
	}
	if json.Unmarshal(raw, &q) == nil {
		a.day, a.used = q.Day, q.Used
	}
}

func (a *AbuseIPDB) saveQuota() {
	_ = os.MkdirAll(a.Dir, 0o755)
	q := struct {
		Day  string `json:"day"`
		Used int    `json:"used"`
	}{a.day, a.used}
	raw, _ := json.Marshal(q)
	_ = os.WriteFile(filepath.Join(a.Dir, abuseQuotaFile), raw, 0o644)
}

// consume reserves one check against today's quota; false when exhausted.
func (a *AbuseIPDB) consume() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	today := time.Now().Format("2006-01-02")
	if a.day != today {
		a.day = today
		a.used = 0
	}
	if a.used >= abuseDailyLimit {
		return false
	}
	a.used++
	a.saveQuota()
	return true
}

// Check queries AbuseIPDB for one IP. Returns ok=false on quota exhaustion,
// network failure, or "no data" (404).
func (a *AbuseIPDB) Check(ctx context.Context, ip string) (ReputationResult, bool) {
	if !a.consume() {
		log.Printf("[enrich] abuseipdb daily quota exhausted — resuming tomorrow")
		return ReputationResult{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.abuseipdb.com/api/v2/check?"+url.Values{"ipAddress": {ip}, "maxAgeInDays": {"90"}}.Encode(), nil)
	if err != nil {
		return ReputationResult{}, false
	}
	req.Header.Set("Key", a.APIKey)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return ReputationResult{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		// Unreported IP — legitimate empty result.
		return ReputationResult{Score: 0, TotalReports: 0}, true
	}
	if resp.StatusCode == 429 {
		log.Printf("[enrich] abuseipdb rate limited — backing off until next pass")
		return ReputationResult{}, false
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		log.Printf("[enrich] abuseipdb error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return ReputationResult{}, false
	}
	var parsed abuseResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return ReputationResult{}, false
	}
	return ReputationResult{
		Score:        parsed.Data.AbuseConfidenceScore,
		TotalReports: parsed.Data.TotalReports,
		LastReported: parsed.Data.LastReportedAt,
	}, true
}
