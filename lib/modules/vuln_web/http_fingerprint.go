// Package vuln_web implements web-layer detection modules. Currently just
// HTTP fingerprinting; the spec's SQLi/XSS/SSRF/etc. detectors are out of
// scope for this minimal core (they are dual-use and require careful
// authorization handling).
package vuln_web

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// FingerprintRule is a single web-tech identification rule. It mirrors
// the JSON schema in data/http_fingerprints.json.
type FingerprintRule struct {
	Name         string            `json:"name"`
	Category     string            `json:"category"`
	HeaderMatch  map[string]string `json:"header_match,omitempty"`
	BodyRegex    string            `json:"body_regex,omitempty"`
	VersionRegex string            `json:"version_regex,omitempty"`
	Confidence   float64           `json:"confidence"`
}

// HTTPFingerprintModule fetches a URL and matches the response against a
// rule set, recording identified tech as Asset.WebTech.
type HTTPFingerprintModule struct {
	rules  []FingerprintRule
	client *utils.HTTPClient
}

// NewHTTPFingerprintModule builds the module. rules typically come from the
// embedded data/http_fingerprints.json (loaded by main and injected here).
func NewHTTPFingerprintModule(rules []FingerprintRule, client *utils.HTTPClient) *HTTPFingerprintModule {
	if client == nil {
		client = utils.NewHTTPClient(10*time.Second, "")
	}
	return &HTTPFingerprintModule{rules: rules, client: client}
}

// Name implements core.Module.
func (m *HTTPFingerprintModule) Name() string { return "http-fingerprint" }

// Plan emits one unit per target URL. Bare hosts are expanded to
// http://host and https://host.
func (m *HTTPFingerprintModule) Plan(task *core.Task) []core.WorkUnit {
	var units []core.WorkUnit
	for _, t := range task.Targets {
		switch {
		case strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://"):
			units = append(units, &httpFPUnit{url: t, rules: m.rules, client: m.client})
		default:
			units = append(units, &httpFPUnit{url: "http://" + t, rules: m.rules, client: m.client})
			units = append(units, &httpFPUnit{url: "https://" + t, rules: m.rules, client: m.client})
		}
	}
	return units
}

type httpFPUnit struct {
	url    string
	rules  []FingerprintRule
	client *utils.HTTPClient
}

func (u *httpFPUnit) ID() string { return fmt.Sprintf("httpfp:%s", u.url) }

func (u *httpFPUnit) Run(ctx context.Context, task *core.Task) error {
	resp, err := u.client.Get(u.url, 1<<20)
	if err != nil {
		// Network/TLS error — not a finding, just unreachable.
		return nil
	}
	matches := matchFingerprints(resp, u.rules)
	for _, mt := range matches {
		task.AddAsset(core.Asset{
			Host:         u.url,
			WebTech:      mt.Name + " " + mt.Version,
			DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	if len(matches) == 0 {
		// Record a bare asset so the operator knows the URL responded.
		task.AddAsset(core.Asset{
			Host:         u.url,
			WebTech:      "",
			DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	return nil
}

// fingerprintMatch is a successful identification.
type fingerprintMatch struct {
	Name    string
	Version string
}

// matchFingerprints applies each rule to the response. A rule matches when
// ALL its header regexes match AND its body regex (if any) matches.
func matchFingerprints(resp *utils.HTTPResponse, rules []FingerprintRule) []fingerprintMatch {
	var out []fingerprintMatch
	for _, r := range rules {
		if !matchHeaders(resp, r.HeaderMatch) {
			continue
		}
		if r.BodyRegex != "" {
			re, err := regexp.Compile(r.BodyRegex)
			if err != nil || !re.MatchString(resp.Body) {
				continue
			}
		}
		ver := ""
		if r.VersionRegex != "" {
			if re, err := regexp.Compile(r.VersionRegex); err == nil {
				if m := re.FindStringSubmatch(resp.Body + " " + headersString(resp)); len(m) > 1 {
					ver = m[1]
				}
			}
		}
		out = append(out, fingerprintMatch{Name: r.Name, Version: ver})
	}
	return out
}

func matchHeaders(resp *utils.HTTPResponse, hs map[string]string) bool {
	for h, pat := range hs {
		re, err := regexp.Compile(pat)
		if err != nil {
			return false
		}
		val := resp.Headers.Get(h)
		if val == "" {
			return false
		}
		if !re.MatchString(val) {
			return false
		}
	}
	return true
}

func headersString(resp *utils.HTTPResponse) string {
	var sb strings.Builder
	for k, vs := range resp.Headers {
		for _, v := range vs {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}
