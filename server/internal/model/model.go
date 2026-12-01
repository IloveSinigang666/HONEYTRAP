// Package model defines the JSON API contract — mirrors packages/shared in the
// TypeScript workspace one-to-one (camelCase field names included).
package model

import "encoding/json"

type Protocol string
type Severity string
type InvestigationStatus string
type SensorStatus string
type IndicatorType string
type IndicatorStatus string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var SeverityRank = map[Severity]int{
	SeverityCritical: 4, SeverityHigh: 3, SeverityMedium: 2, SeverityLow: 1, SeverityInfo: 0,
}

type ServiceProfile struct {
	Banner           string   `json:"banner"`
	OsFingerprint    string   `json:"osFingerprint"`
	MaxSessions      int      `json:"maxSessions"`
	PromptDelayMs    int      `json:"promptDelayMs"`
	DecoyCredentials []string `json:"decoyCredentials"`
	Enabled          bool     `json:"enabled"`
}

type Sensor struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Protocol      Protocol      `json:"protocol"`
	Segment       string        `json:"segment"`
	Status        SensorStatus  `json:"status"`
	BindAddress   string        `json:"bindAddress"`
	Version       string        `json:"version"`
	UptimeSeconds int64         `json:"uptimeSeconds"`
	UptimePct     float64       `json:"uptimePct"`
	LastHeartbeat string        `json:"lastHeartbeat"`
	Events24h     int64         `json:"events24h"`
	Profile       ServiceProfile `json:"profile"`
	CreatedAt     string        `json:"createdAt"`
}

type GeoInfo struct {
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ASN         string  `json:"asn"`
	ISP         string  `json:"isp"`
}

type SourceReputation struct {
	Score     int64     `json:"score"`
	Listings  []string  `json:"listings"`
	FirstSeen string    `json:"firstSeen"`
	LastSeen  string    `json:"lastSeen"`
}

type SourceIntel struct {
	IP                string          `json:"ip"`
	Geo               GeoInfo         `json:"geo"`
	Reputation        SourceReputation `json:"reputation"`
	TotalSessions     int64           `json:"totalSessions"`
	CriticalSessions  int64           `json:"criticalSessions"`
	Protocols         []Protocol      `json:"protocols"`
	TopClassification string          `json:"topClassification"`
	LastEventAt       string          `json:"lastEventAt"`
}

type SanitizedDetail struct {
	Fields        map[string]string `json:"fields"`
	RedactedCount int               `json:"redactedCount"`
}

type SecurityEvent struct {
	ID           string          `json:"id"`
	SessionID    string          `json:"sessionId"`
	SensorID     string          `json:"sensorId"`
	Protocol     Protocol        `json:"protocol"`
	Timestamp    string          `json:"timestamp"`
	SourceIP     string          `json:"sourceIp"`
	Type         string          `json:"type"`
	Summary      string          `json:"summary"`
	Severity     Severity        `json:"severity"`
	Detail       SanitizedDetail `json:"detail"`
	TechniqueIDs []string        `json:"techniqueIds"`
}

type AnalystNote struct {
	ID        string `json:"id"`
	Author    string `json:"author"`
	CreatedAt string `json:"createdAt"`
	Body      string `json:"body"`
}

type Session struct {
	ID                       string               `json:"id"`
	SensorID                 string               `json:"sensorId"`
	Protocol                 Protocol             `json:"protocol"`
	SourceIP                 string               `json:"sourceIp"`
	StartedAt                string               `json:"startedAt"`
	EndedAt                  *string              `json:"endedAt"`
	DurationMs               int64                `json:"durationMs"`
	EventCount               int64                `json:"eventCount"`
	Severity                 Severity             `json:"severity"`
	Status                   string               `json:"status"`
	Classification           string               `json:"classification"`
	ClassificationConfidence float64              `json:"classificationConfidence"`
	TechniqueIDs             []string             `json:"techniqueIds"`
	InvestigationStatus      InvestigationStatus  `json:"investigationStatus"`
	RiskScore                int64                `json:"riskScore"`
	AnalystNotes             []AnalystNote        `json:"analystNotes"`
}

type SessionDetail struct {
	Session            Session     `json:"session"`
	Events             []SecurityEvent `json:"events"`
	Source             *SourceIntel    `json:"source"`
	RelatedIndicators  []Indicator     `json:"relatedIndicators"`
}

type Indicator struct {
	ID                 string           `json:"id"`
	Type               IndicatorType    `json:"type"`
	Value              string           `json:"value"`
	Confidence         int64            `json:"confidence"`
	Severity           Severity         `json:"severity"`
	Sources            []string         `json:"sources"`
	FirstSeen          string           `json:"firstSeen"`
	LastSeen           string           `json:"lastSeen"`
	OccurrenceCount    int64            `json:"occurrenceCount"`
	RelatedTechniqueIDs []string        `json:"relatedTechniqueIds"`
	Tags               []string         `json:"tags"`
	Status             IndicatorStatus  `json:"status"`
}

type AttackTactic struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

type AttackTechnique struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	TacticIDs     []string `json:"tacticIds"`
	Description   string   `json:"description"`
	Platforms     []string `json:"platforms"`
	DetectionHint string   `json:"detectionHint"`
	IsSubTechnique bool    `json:"isSubTechnique"`
	ParentID      *string  `json:"parentId"`
}

type TechniqueObservation struct {
	TechniqueID  string   `json:"techniqueId"`
	Name         string   `json:"name"`
	TacticIDs    []string `json:"tacticIds"`
	Count        int64    `json:"count"`
	Confidence   int64    `json:"confidence"`
	SessionCount int64    `json:"sessionCount"`
	LastObserved string   `json:"lastObserved"`
}

type AttackMatrixPayload struct {
	Tactics         []AttackTactic                  `json:"tactics"`
	Techniques      []AttackTechnique               `json:"techniques"`
	Observations    map[string]TechniqueObservation  `json:"observations"`
	ObservedCount   int                             `json:"observedCount"`
	TotalTechniques int                             `json:"totalTechniques"`
}

type KpiDelta struct {
	Direction string  `json:"direction"` // up | down | flat
	Value     float64 `json:"value"`
}

type KpiValue struct {
	Value int64    `json:"value"`
	Delta KpiDelta `json:"delta"`
}

type Kpis struct {
	ActiveSensors     KpiValue `json:"activeSensors"`
	TotalInteractions KpiValue `json:"totalInteractions"`
	UniqueSources     KpiValue `json:"uniqueSources"`
	ActiveSessions    KpiValue `json:"activeSessions"`
	Indicators        KpiValue `json:"indicators"`
	TechniquesObserved KpiValue `json:"techniquesObserved"`
}

type TimeseriesPoint struct {
	Timestamp     string `json:"timestamp"`
	Label         string `json:"label"`
	Interactions  int64  `json:"interactions"`
	UniqueSources int64  `json:"uniqueSources"`
}

type ProtocolSlice struct {
	Protocol      Protocol `json:"protocol"`
	Count         int64    `json:"count"`
	UniqueSources int64    `json:"uniqueSources"`
}

type GeoBucket struct {
	CountryCode string  `json:"countryCode"`
	Country     string  `json:"country"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	Count       int64   `json:"count"`
}

type SensorHealth struct {
	SensorID      string       `json:"sensorId"`
	Name          string       `json:"name"`
	Protocol      Protocol     `json:"protocol"`
	Status        SensorStatus `json:"status"`
	UptimePct     float64      `json:"uptimePct"`
	Events24h     int64        `json:"events24h"`
	LastHeartbeat string       `json:"lastHeartbeat"`
	Segment       string       `json:"segment"`
}

type RecentSessionRow struct {
	ID                  string              `json:"id"`
	Timestamp           string              `json:"timestamp"`
	SourceIP            string              `json:"sourceIp"`
	CountryCode         string              `json:"countryCode"`
	Protocol            Protocol            `json:"protocol"`
	SensorID            string              `json:"sensorId"`
	Classification      string              `json:"classification"`
	Severity            Severity            `json:"severity"`
	InvestigationStatus InvestigationStatus `json:"investigationStatus"`
	RiskScore           int64               `json:"riskScore"`
}

type OverviewPayload struct {
	Range                string            `json:"range"`
	Kpis                 Kpis              `json:"kpis"`
	ActivityTrend        []TimeseriesPoint `json:"activityTrend"`
	ProtocolDistribution []ProtocolSlice   `json:"protocolDistribution"`
	GeoDistribution      []GeoBucket       `json:"geoDistribution"`
	RecentSessions       []RecentSessionRow `json:"recentSessions"`
	SensorHealth         []SensorHealth    `json:"sensorHealth"`
	TopTechniques        []TechniqueObservation `json:"topTechniques"`
	GeneratedAt          string            `json:"generatedAt"`
}

type AnalyticsPayload struct {
	Range             string `json:"range"`
	SessionsByProtocol []SessionsByProtocolPoint `json:"sessionsByProtocol"`
	SeverityMix       []SeverityMixPoint        `json:"severityMix"`
	HourlyHeatmap     []HeatmapCell             `json:"hourlyHeatmap"`
	TopCountries      []CountryCount            `json:"topCountries"`
	EventTypes        []EventTypeCount          `json:"eventTypes"`
	DurationBuckets   []DurationBucket          `json:"durationBuckets"`
	TopSources        []SourceIntel             `json:"topSources"`
}

type SessionsByProtocolPoint struct {
	Timestamp string `json:"timestamp"`
	Label     string `json:"label"`
	SSH       int64  `json:"ssh"`
	HTTP      int64  `json:"http"`
	FTP       int64  `json:"ftp"`
	MySQL     int64  `json:"mysql"`
}

type SeverityMixPoint struct {
	Timestamp string  `json:"timestamp"`
	Label     string  `json:"label"`
	Critical  int64   `json:"critical"`
	High      int64   `json:"high"`
	Medium    int64   `json:"medium"`
	Low       int64   `json:"low"`
	Info      int64   `json:"info"`
}

type HeatmapCell struct {
	Day   int   `json:"day"`
	Hour  int   `json:"hour"`
	Count int64 `json:"count"`
}

type CountryCount struct {
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	Count       int64  `json:"count"`
}

type EventTypeCount struct {
	Type     string   `json:"type"`
	Label    string   `json:"label"`
	Count    int64    `json:"count"`
	Severity Severity `json:"severity"`
}

type DurationBucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type Paged struct {
	Items    json.RawMessage `json:"-"`
	// marshaled manually by handlers
}

type AuditLog struct {
	ID      string `json:"id"`
	At      string `json:"at"`
	Actor   string `json:"actor"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Detail  string `json:"detail"`
	Outcome string `json:"outcome"`
}

type Integration struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Status      string `json:"status"`
	KeyLast4    string `json:"keyLast4"`
	LastSync    string `json:"lastSync"`
	DocsURL     string `json:"docsUrl"`
}

type Settings struct {
	RetentionDays       int64  `json:"retentionDays"`
	RetentionUsedGb     float64 `json:"retentionUsedGb"`
	RetentionTotalGb    int64  `json:"retentionTotalGb"`
	RedactPasswords     bool   `json:"redactPasswords"`
	SanitizeUserAgents  bool   `json:"sanitizeUserAgents"`
	HashIpsInExports    bool   `json:"hashIpsInExports"`
	LiveStreamEnabled   bool   `json:"liveStreamEnabled"`
	StreamMinIntervalMs int64  `json:"streamMinIntervalMs"`
	StreamMaxIntervalMs int64  `json:"streamMaxIntervalMs"`
	APITokenLast4       string `json:"apiTokenLast4"`
}

type Report struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"`
	Title       string            `json:"title"`
	PeriodStart string            `json:"periodStart"`
	PeriodEnd   string            `json:"periodEnd"`
	GeneratedAt string            `json:"generatedAt"`
	Blocks      []json.RawMessage `json:"blocks"`
}

type NotificationItem struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Severity  Severity `json:"severity"`
	At        string   `json:"at"`
	SessionID string   `json:"sessionId"`
	Protocol  Protocol `json:"protocol"`
}

type StreamMessage struct {
	Kind    string          `json:"kind"`
	At      string          `json:"at"`
	Event   *SecurityEvent  `json:"event,omitempty"`
	Session *Session        `json:"session,omitempty"`
	Stats   *StreamStats    `json:"stats,omitempty"`
}

type StreamStats struct {
	SensorsOnline  int64 `json:"sensorsOnline"`
	EventsTotal    int64 `json:"eventsTotal"`
	SessionsActive int64 `json:"sessionsActive"`
}

type ListResponse struct {
	Items    interface{} `json:"items"`
	Total    int64       `json:"total"`
	Page     int64       `json:"page"`
	PageSize int64       `json:"pageSize"`
}
