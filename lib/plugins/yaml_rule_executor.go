// Package plugins implements rule-based POC executors. Currently only the
// YAML format (a Nuclei-compatible subset) is supported.
//
// Supported YAML schema:
//
//	id: my-poc
//	info:
//	  name: Some detection
//	  severity: info    # info | low | medium | high | critical
//	  reference: https://...
//	http:
//	  - method: GET
//	    path:
//	      - "{{BaseURL}}/some/path"
//	    headers:
//	      X-Custom: value
//	    matchers:
//	      - type: status
//	        status:
//	          - 200
//	      - type: word
//	        part: body     # body | header | all
//	        words:
//	          - "some marker"
//	        condition: or   # or | and (default or)
//	      - type: regex
//	        part: body
//	        regex:
//	          - "version.*([0-9.]+)"
//
// Multiple matchers within a request default to AND (all must match).
package plugins

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// YAMLInfo holds POC metadata.
type YAMLInfo struct {
	Name      string `yaml:"name"`
	Severity  string `yaml:"severity"`
	Reference string `yaml:"reference"`
}

// YAMLMatcher is one matching rule.
type YAMLMatcher struct {
	Type      string   `yaml:"type"`      // status | word | regex
	Part      string   `yaml:"part"`      // body | header | all (default body)
	Status    []int    `yaml:"status"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Condition string   `yaml:"condition"` // or | and (within this matcher)
	Negative  bool     `yaml:"negative"`
}

// YAMLRequest is one HTTP request in a POC.
type YAMLRequest struct {
	Method   string         `yaml:"method"`
	Path     []string       `yaml:"path"`
	Headers  map[string]string `yaml:"headers"`
	Matchers []YAMLMatcher  `yaml:"matchers"`
}

// YAMLPOC is the parsed top-level rule.
type YAMLPOC struct {
	ID   string       `yaml:"id"`
	Info YAMLInfo     `yaml:"info"`
	HTTP []YAMLRequest `yaml:"http"`
}

// LoadYAMLPOCs walks a directory and parses every .yaml/.yml file into a
// YAMLPOC. Returns an error only on directory read failure; individual
// parse errors are skipped with a warning logged via the logger.
func LoadYAMLPOCs(dir string, log *utils.Logger) ([]*YAMLPOC, error) {
	var pocs []*YAMLPOC
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			if log != nil {
				log.Warnf("read %s: %v", path, err)
			}
			continue
		}
		var p YAMLPOC
		if err := yaml.Unmarshal(b, &p); err != nil {
			if log != nil {
				log.Warnf("parse %s: %v", path, err)
			}
			continue
		}
		if p.ID == "" {
			p.ID = strings.TrimSuffix(name, filepath.Ext(name))
		}
		pocs = append(pocs, &p)
	}
	return pocs, nil
}

// YAMLRuleModule runs a set of YAML POCs against each target URL.
type YAMLRuleModule struct {
	pocs   []*YAMLPOC
	client *utils.HTTPClient
}

// NewYAMLRuleModule wires up the module. POCs are loaded by the caller
// (main.go) and injected.
func NewYAMLRuleModule(pocs []*YAMLPOC, client *utils.HTTPClient) *YAMLRuleModule {
	if client == nil {
		client = utils.NewHTTPClient(10*time.Second, "")
	}
	return &YAMLRuleModule{pocs: pocs, client: client}
}

// Name implements core.Module.
func (m *YAMLRuleModule) Name() string { return "yaml-poc" }

// Plan emits one unit per (target, poc) pair.
func (m *YAMLRuleModule) Plan(task *core.Task) []core.WorkUnit {
	var units []core.WorkUnit
	for _, t := range task.Targets {
		base := utils.NormalizeURL(t)
		if base == "" {
			continue
		}
		for _, p := range m.pocs {
			units = append(units, &yamlPOCUnit{baseURL: base, poc: p, client: m.client})
		}
	}
	return units
}

type yamlPOCUnit struct {
	baseURL string
	poc     *YAMLPOC
	client  *utils.HTTPClient
}

func (u *yamlPOCUnit) ID() string {
	return fmt.Sprintf("poc:%s@%s", u.poc.ID, u.baseURL)
}

func (u *yamlPOCUnit) Run(ctx context.Context, task *core.Task) error {
	for _, req := range u.poc.HTTP {
		method := strings.ToUpper(req.Method)
		if method == "" {
			method = "GET"
		}
		for _, pathTmpl := range req.Path {
			url := strings.ReplaceAll(pathTmpl, "{{BaseURL}}", u.baseURL)
			resp, err := u.client.Do(method, url, req.Headers, nil, 1<<20)
			if err != nil || resp == nil {
				continue
			}
			if !matchAll(resp, req.Matchers) {
				continue
			}
			// All matchers passed → record a finding.
			ver := extractVersion(resp, u.poc)
			task.AddVulnerability(core.Vulnerability{
				ID:         u.poc.ID,
				Name:       u.poc.Info.Name,
				Severity:   parseSeverity(u.poc.Info.Severity),
				Type:       "poc",
				Target:     u.baseURL,
				URL:        url,
				Method:     method,
				Evidence:   buildEvidence(resp),
				Confidence: 0.8,
				Reference:  u.poc.Info.Reference,
			})
			if ver != "" {
				// Stash version in evidence already; nothing else to do.
				_ = ver
			}
			// One finding per POC is enough; stop after first match.
			return nil
		}
	}
	return nil
}

// matchAll returns true if every matcher in the list matches. An empty
// matcher list returns false (no matchers = no finding).
func matchAll(resp *utils.HTTPResponse, matchers []YAMLMatcher) bool {
	if len(matchers) == 0 {
		return false
	}
	for _, m := range matchers {
		if !matchOne(resp, m) {
			return false
		}
	}
	return true
}

func matchOne(resp *utils.HTTPResponse, m YAMLMatcher) bool {
	var ok bool
	switch m.Type {
	case "status":
		ok = matchStatus(resp, m.Status)
	case "word":
		ok = matchWords(resp, m)
	case "regex":
		ok = matchRegexs(resp, m)
	default:
		ok = false
	}
	if m.Negative {
		return !ok
	}
	return ok
}

func matchStatus(resp *utils.HTTPResponse, statuses []int) bool {
	for _, s := range statuses {
		if resp.StatusCode == s {
			return true
		}
	}
	return false
}

func matchWords(resp *utils.HTTPResponse, m YAMLMatcher) bool {
	hay := partText(resp, m.Part)
	cond := strings.ToLower(m.Condition)
	if cond == "" {
		cond = "or"
	}
	switch cond {
	case "and":
		for _, w := range m.Words {
			if !strings.Contains(hay, w) {
				return false
			}
		}
		return true
	default: // or
		for _, w := range m.Words {
			if strings.Contains(hay, w) {
				return true
			}
		}
		return false
	}
}

func matchRegexs(resp *utils.HTTPResponse, m YAMLMatcher) bool {
	hay := partText(resp, m.Part)
	cond := strings.ToLower(m.Condition)
	if cond == "" {
		cond = "or"
	}
	switch cond {
	case "and":
		for _, r := range m.Regex {
			re, err := regexp.Compile(r)
			if err != nil || !re.MatchString(hay) {
				return false
			}
		}
		return true
	default:
		for _, r := range m.Regex {
			re, err := regexp.Compile(r)
			if err != nil {
				continue
			}
			if re.MatchString(hay) {
				return true
			}
		}
		return false
	}
}

func partText(resp *utils.HTTPResponse, part string) string {
	switch strings.ToLower(part) {
	case "header":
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
	case "all":
		return resp.Body + " " + resp.Headers.Get("Server")
	default:
		return resp.Body
	}
}

func extractVersion(resp *utils.HTTPResponse, p *YAMLPOC) string {
	// Best-effort: look for "version" capture in any regex matcher.
	for _, req := range p.HTTP {
		for _, m := range req.Matchers {
			if m.Type != "regex" {
				continue
			}
			for _, r := range m.Regex {
				re, err := regexp.Compile(r)
				if err != nil {
					continue
				}
				if mm := re.FindStringSubmatch(partText(resp, m.Part)); len(mm) > 1 {
					return mm[1]
				}
			}
		}
	}
	return ""
}

func buildEvidence(resp *utils.HTTPResponse) string {
	body := resp.Body
	if len(body) > 200 {
		body = body[:200] + "..."
	}
	return fmt.Sprintf("status=%d body_sample=%q", resp.StatusCode, body)
}

func parseSeverity(s string) core.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return core.SevCritical
	case "high":
		return core.SevHigh
	case "medium":
		return core.SevMedium
	case "low":
		return core.SevLow
	default:
		return core.SevInfo
	}
}
