// Package utils: bedong.go 被动扫描核心逻辑。
// 接收 HTTP 请求响应对，匹配指纹库、敏感信息正则，返回发现结果。
package utils

import (
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Finding 被动扫描发现
type Finding struct {
	Type        string `json:"type"`        // fingerprint / sensitive / vuln
	Name        string `json:"name"`        // 名称
	Severity    string `json:"severity"`    // info/low/medium/high/critical
	Description string `json:"description"` // 描述
	Evidence    string `json:"evidence"`    // 证据
	URL         string `json:"url"`         // 关联 URL
}

// 敏感信息正则库
var sensitivePatterns = []struct {
	Name    string
	Pattern string
}{
	{"Email", `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`},
	{"Phone-CN", `\b1[3-9]\d{9}\b`},
	{"IDCard-CN", `\b\d{17}[\dXx]\b`},
	{"AWS-AccessKey", `AKIA[0-9A-Z]{16}`},
	{"AWS-Secret", `(?i)aws_secret_access_key["\s:=]+([A-Za-z0-9/+=]{40})`},
	{"PrivateKey", `-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----`},
	{"JWT", `\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`},
	{"GitHub-Token", `gh[pousr]_[A-Za-z0-9]{36}`},
	{"Slack-Token", `xox[baprs]-[A-Za-z0-9-]+`},
	{"SQL-Error", `(?i)(sql syntax|mysql_fetch|ORA-\d+|SQLSTATE\[\w+\])`},
	{"Stack-Trace", `(?i)(at (java|org|com|sun)\.[a-zA-Z0-9_.]+|Traceback \(most recent call last\))`},
	{"Internal-IP", `\b(10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`},
}

var compiledSensitive []*regexp.Regexp

func init() {
	for _, p := range sensitivePatterns {
		re, err := regexp.Compile(p.Pattern)
		if err == nil {
			compiledSensitive = append(compiledSensitive, re)
		}
	}
}

// AnalyzeTraffic 分析 HTTP 请求响应对，返回发现的指纹与敏感信息
func AnalyzeTraffic(req *http.Request, resp *http.Response) []Finding {
	var findings []Finding
	if resp == nil {
		return findings
	}

	// 读取响应体
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return findings
	}
	body := string(bodyBytes)
	// 恢复 body 供后续使用
	resp.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))

	// 1. HTTP 服务器指纹匹配
	r := GetResources()
	if r != nil {
		for _, fp := range r.HTTPFingerprints {
			if matchFingerprint(resp, body, fp.Pattern) {
				findings = append(findings, Finding{
					Type:        "fingerprint",
					Name:        fp.Name,
					Severity:    "info",
					Description: "HTTP 服务器指纹: " + fp.Type,
					Evidence:    fp.Pattern,
					URL:         req.URL.String(),
				})
			}
		}
		// 2. Web 应用指纹匹配
		for _, fp := range r.WebFingerprints {
			if matchFingerprint(resp, body, fp.Pattern) {
				findings = append(findings, Finding{
					Type:        "fingerprint",
					Name:        fp.Name,
					Severity:    "info",
					Description: "Web 应用指纹: " + fp.Type,
					Evidence:    fp.Pattern,
					URL:         req.URL.String(),
				})
			}
		}
	}

	// 3. 敏感信息检测
	for i, p := range sensitivePatterns {
		if i >= len(compiledSensitive) {
			break
		}
		matches := compiledSensitive[i].FindAllString(body, -1)
		if len(matches) > 0 {
			findings = append(findings, Finding{
				Type:        "sensitive",
				Name:        p.Name,
				Severity:    severityForSensitive(p.Name),
				Description: "敏感信息泄露: " + p.Name,
				Evidence:    matches[0],
				URL:         req.URL.String(),
			})
		}
	}

	// 4. 安全响应头检查
	findings = append(findings, checkSecurityHeaders(req, resp)...)

	return findings
}

// matchFingerprint 检查 Server header 与 body 是否匹配指纹
func matchFingerprint(resp *http.Response, body, pattern string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return strings.Contains(body, pattern) || strings.Contains(resp.Header.Get("Server"), pattern)
	}
	if re.MatchString(resp.Header.Get("Server")) {
		return true
	}
	if re.MatchString(body) {
		return true
	}
	// 也检查 Set-Cookie、Powered-By
	if re.MatchString(resp.Header.Get("X-Powered-By")) {
		return true
	}
	return false
}

// severityForSensitive 返回敏感信息严重等级
func severityForSensitive(name string) string {
	switch name {
	case "PrivateKey", "AWS-Secret", "GitHub-Token", "Slack-Token":
		return "critical"
	case "AWS-AccessKey", "JWT", "IDCard-CN":
		return "high"
	case "Email", "Phone-CN", "SQL-Error", "Stack-Trace":
		return "medium"
	default:
		return "low"
	}
}

// checkSecurityHeaders 检查响应中缺失的安全头
func checkSecurityHeaders(req *http.Request, resp *http.Response) []Finding {
	var findings []Finding
	required := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY|SAMEORIGIN",
		"Strict-Transport-Security": "max-age=",
		"Content-Security-Policy": "default-src|script-src",
	}
	for h, expected := range required {
		val := resp.Header.Get(h)
		if val == "" {
			findings = append(findings, Finding{
				Type:        "misconfig",
				Name:        "Missing-" + h,
				Severity:    "low",
				Description: "缺失安全响应头: " + h,
				Evidence:    "",
				URL:         req.URL.String(),
			})
		} else if expected != "" && !strings.Contains(val, expected) {
			findings = append(findings, Finding{
				Type:        "misconfig",
				Name:        "Weak-" + h,
				Severity:    "low",
				Description: "安全响应头配置偏弱: " + h + "=" + val,
				Evidence:    val,
				URL:         req.URL.String(),
			})
		}
	}
	return findings
}
