package core

import "sync"

// Severity levels, ordered low → critical.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Asset is a discovered host/port/service.
type Asset struct {
	Host      string `json:"host"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"` // tcp/udp
	Service   string `json:"service,omitempty"`  // ssh, http, mysql...
	Banner    string `json:"banner,omitempty"`
	Version   string `json:"version,omitempty"`
	WebTech   string `json:"web_tech,omitempty"`
	DiscoveredAt string `json:"discovered_at"`
}

// Vulnerability is a single finding.
type Vulnerability struct {
	ID         string   `json:"id"`           // CVE or internal id
	Name       string   `json:"name"`
	Severity   Severity `json:"severity"`
	Type       string   `json:"type"`         // sql-injection, xss, cve, ...
	Target     string   `json:"target"`       // host or URL
	URL        string   `json:"url,omitempty"`
	Method     string   `json:"method,omitempty"`
	Parameter  string   `json:"parameter,omitempty"`
	Payload    string   `json:"payload,omitempty"`
	Evidence   string   `json:"evidence,omitempty"`
	Confidence float64  `json:"confidence"`   // 0..1
	Reference  string   `json:"reference,omitempty"`
}

// Result is the aggregated output of a Task.
type Result struct {
	mu             sync.Mutex
	Assets         []Asset         `json:"assets"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	// dedupKey -> bool, for three-dimensional dedup: URL + type + parameter.
	seen map[string]struct{}
}

// NewResult returns an empty Result.
func NewResult() *Result {
	return &Result{seen: make(map[string]struct{})}
}

// AddAsset appends an asset (no dedup; callers may pre-check).
func (r *Result) AddAsset(a Asset) {
	r.mu.Lock()
	r.Assets = append(r.Assets, a)
	r.mu.Unlock()
}

// AddVulnerability appends a vuln with three-dimensional dedup.
// Returns true if added, false if it was a duplicate.
func (r *Result) AddVulnerability(v Vulnerability) bool {
	key := v.URL + "|" + v.Type + "|" + v.Parameter
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[key]; ok {
		return false
	}
	r.seen[key] = struct{}{}
	r.Vulnerabilities = append(r.Vulnerabilities, v)
	return true
}

// Stats holds aggregated counts.
type Stats struct {
	TotalAssets int            `json:"total_assets"`
	TotalVulns  int            `json:"total_vulns"`
	BySeverity  map[Severity]int `json:"by_severity"`
}

// Stats returns a snapshot of counts by severity.
func (r *Result) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Stats{
		TotalAssets: len(r.Assets),
		TotalVulns:  len(r.Vulnerabilities),
		BySeverity:  map[Severity]int{},
	}
	for _, v := range r.Vulnerabilities {
		s.BySeverity[v.Severity]++
	}
	return s
}

// SeverityRank lets callers sort vulns by severity.
func SeverityRank(s Severity) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	default:
		return 0
	}
}
