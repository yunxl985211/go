// Package vuln_web: api_security.go API 安全检测（未授权访问/BOLA/速率限制缺失）。
// 针对 REST API 端点检测常见 API 安全问题（OWASP API Top 10）。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// APISecurityScanner API 安全扫描器
type APISecurityScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewAPISecurityScanner 创建扫描器
func NewAPISecurityScanner(timeout time.Duration) *APISecurityScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &APISecurityScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对 API 端点执行安全检测
// endpoints：API 路径列表（如 /api/v1/users, /api/v1/users/{id}）
func (a *APISecurityScanner) Scan(baseURL string, endpoints []string) []core.Vulnerability {
	var vulns []core.Vulnerability

	for _, ep := range endpoints {
		fullURL := joinPath(baseURL, ep)
		// 1. 未授权访问检测：不带 token 访问需认证端点
		if v := a.detectUnauthenticated(fullURL); v != nil {
			vulns = append(vulns, *v)
		}
		// 2. BOLA：尝试越权访问其他用户资源
		if v := a.detectBOLA(fullURL); v != nil {
			vulns = append(vulns, *v)
		}
		// 3. 速率限制缺失：高频请求测试
		if v := a.detectNoRateLimit(fullURL); v != nil {
			vulns = append(vulns, *v)
		}
		// 4. 过度数据暴露：检查响应中是否含敏感字段
		if v := a.detectDataExposure(fullURL); v != nil {
			vulns = append(vulns, *v)
		}
	}
	return vulns
}

// detectUnauthenticated 未授权访问检测
func (a *APISecurityScanner) detectUnauthenticated(apiURL string) *core.Vulnerability {
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", a.userAgent)
	// 不携带 Authorization/Cookie
	resp, err := a.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	bodyStr := string(body)

	// 200 + 返回数据：未授权访问
	if resp.StatusCode == 200 && len(bodyStr) > 10 {
		// 排除公开 API（如 /api/version, /api/health）
		lower := strings.ToLower(apiURL)
		if strings.Contains(lower, "health") || strings.Contains(lower, "version") ||
			strings.Contains(lower, "public") || strings.Contains(lower, "docs") ||
			strings.Contains(lower, "swagger") || strings.Contains(lower, "openapi") {
			return nil
		}
		return &core.Vulnerability{
			Name:        "API 未授权访问",
			Severity:    "high",
			Category:    "API",
			Target:      apiURL,
			Evidence:    fmt.Sprintf("no_auth status=%d body_len=%d", resp.StatusCode, len(bodyStr)),
			Description: fmt.Sprintf("API 端点 %s 未携带认证 token 即可访问，可能泄露敏感数据", apiURL),
			Remediation: "对所有非公开 API 强制认证；使用 JWT/OAuth2；实施基于角色的访问控制。",
			References:  []string{"https://owasp.org/www-project-api-security/"},
			Discovered:  time.Now().Unix(),
		}
	}
	return nil
}

// detectBOLA BOLA（Broken Object Level Authorization）检测
func (a *APISecurityScanner) detectBOLA(apiURL string) *core.Vulnerability {
	// 尝试遍历 ID 1, 2, 3 看是否能访问其他用户资源
	// 仅在 URL 含 /{id}/ 模式时测试
	if !strings.Contains(apiURL, "{id}") && !strings.Contains(apiURL, ":id") {
		return nil
	}
	for _, id := range []string{"1", "2", "3", "0", "admin"} {
		testURL := strings.ReplaceAll(apiURL, "{id}", id)
		testURL = strings.ReplaceAll(testURL, ":id", id)
		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", a.userAgent)
		resp, err := a.client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == 200 && len(body) > 20 {
			return &core.Vulnerability{
				Name:        "BOLA（越权访问）",
				Severity:    "critical",
				Category:    "API",
				Target:      apiURL,
				Evidence:    fmt.Sprintf("tested_id=%s status=%d body_len=%d", id, resp.StatusCode, len(body)),
				Description: fmt.Sprintf("API 端点 %s 可通过遍历 ID 访问其他用户资源（BOLA）", apiURL),
				Remediation: "对所有对象访问实施所属权校验；使用不可预测的 UUID 替代自增 ID；拒绝非本人资源访问。",
				References:  []string{"https://owasp.org/www-project-api-security/editions/2023/en/0xa1-broken-object-level-authorization/"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// detectNoRateLimit 速率限制缺失检测
func (a *APISecurityScanner) detectNoRateLimit(apiURL string) *core.Vulnerability {
	// 连续 20 次请求看是否触发 429
	blocked := false
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest("GET", apiURL, nil)
		req.Header.Set("User-Agent", a.userAgent)
		resp, err := a.client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == 429 {
			blocked = true
			break
		}
	}
	if !blocked {
		return &core.Vulnerability{
			Name:        "API 速率限制缺失",
			Severity:    "low",
			Category:    "API",
			Target:      apiURL,
			Evidence:    "20 requests without 429",
			Description: fmt.Sprintf("API 端点 %s 连续 20 次请求未触发速率限制，可被滥用或暴力枚举", apiURL),
			Remediation: "实施基于 IP/用户的速率限制（如 100 次/分钟）；使用 429 状态码；引入 Retry-After 头。",
			References:  []string{"https://owasp.org/www-project-api-security/"},
			Discovered:  time.Now().Unix(),
		}
	}
	return nil
}

// detectDataExposure 过度数据暴露检测
func (a *APISecurityScanner) detectDataExposure(apiURL string) *core.Vulnerability {
	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Set("User-Agent", a.userAgent)
	resp, err := a.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	bodyStr := strings.ToLower(string(body))

	sensitiveFields := []string{
		"password", "passwd", "pwd",
		"secret", "api_key", "apikey", "access_token", "refresh_token",
		"private_key", "ssn", "credit_card", "card_number", "cvv",
		"date_of_birth", "dob",
	}
	for _, field := range sensitiveFields {
		if strings.Contains(bodyStr, "\""+field+"\"") {
			return &core.Vulnerability{
				Name:        "API 过度数据暴露",
				Severity:    "high",
				Category:    "API",
				Target:      apiURL,
				Evidence:    fmt.Sprintf("sensitive_field=%s in response", field),
				Description: fmt.Sprintf("API 端点 %s 响应中包含敏感字段 %s，可能导致数据泄露", apiURL, field),
				Remediation: "使用字段过滤/白名单机制；仅在必要时返回敏感字段；实施响应脱敏。",
				References:  []string{"https://owasp.org/www-project-api-security/"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// joinPath 拼接 base 与 path
func joinPath(base, path string) string {
	if path == "" {
		return base
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimRight(base, "/") + path
}
