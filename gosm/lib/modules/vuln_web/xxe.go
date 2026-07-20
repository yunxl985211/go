// Package vuln_web: xxe.go XXE 检测（XML 外部实体注入）。
// 通过向 XML 端点注入外部实体读取本地文件/SSRF。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// XXEScanner XXE 扫描器
type XXEScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewXXEScanner 创建扫描器
func NewXXEScanner(timeout time.Duration) *XXEScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &XXEScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对 XML 端点执行 XXE 检测
// endpoint：目标 URL；method：HTTP 方法；bodyField：原始 body 中可被 XML 替换的字段（如为空则直接 POST XML）
func (s *XXEScanner) Scan(endpoint, method string) ([]core.Vulnerability, error) {
	if method == "" {
		method = "POST"
	}
	var vulns []core.Vulnerability

	for _, payload := range config.XXEPayloads {
		body, status, err := s.sendXML(endpoint, method, payload)
		if err != nil || body == "" {
			continue
		}
		// 检查响应中是否包含文件读取特征
		for _, indicator := range config.XXEIndicatorPatterns {
			if strings.Contains(body, indicator) {
				vulns = append(vulns, core.Vulnerability{
					Name:        "XXE（XML 外部实体注入）",
					Severity:    "critical",
					Category:    "XXE",
					Target:      endpoint,
					Evidence:    fmt.Sprintf("payload=%s status=%d indicator=%s", payload, status, indicator),
					Description: fmt.Sprintf("端点 %s 接受 XML 外部实体，可读取本地文件或发起 SSRF（指示器：%s）", endpoint, indicator),
					Remediation: "禁用 XML 解析器的 DTD 与外部实体；使用安全的 XML 解析器配置（如 FEATURE_SECURE_PROCESSING）；过滤 XML 中的 DOCTYPE/ENTITY 关键字。",
					References:  []string{"https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"},
					Discovered:  time.Now().Unix(),
				})
				break
			}
		}
		// 检查是否读取到 /etc/passwd
		if strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
			vulns = append(vulns, core.Vulnerability{
				Name:        "XXE（任意文件读取）",
				Severity:    "critical",
				Category:    "XXE",
				Target:      endpoint,
				Evidence:    fmt.Sprintf("payload=%s status=%d read=/etc/passwd", payload, status),
				Description: fmt.Sprintf("端点 %s 存在 XXE，可直接读取 /etc/passwd 等敏感文件", endpoint),
				Remediation: "禁用 XML 解析器的 DTD 与外部实体；使用白名单校验 XML 内容。",
				References:  []string{"https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"},
				Discovered:  time.Now().Unix(),
			})
			break
		}
	}
	return vulns, nil
}

// sendXML 发送 XML 请求
func (s *XXEScanner) sendXML(endpoint, method, xmlPayload string) (string, int, error) {
	req, err := http.NewRequest(method, endpoint, strings.NewReader(xmlPayload))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("User-Agent", s.userAgent)

	resp, err := s.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(body), resp.StatusCode, nil
}

// FindXMLEndpoints 从爬取结果中查找疑似 XML 端点
// 命中条件：Content-Type 含 xml，或 URL 路径含 xml/api/soap
func FindXMLEndpoints(results []CrawlResult, responseHeaders map[string]map[string]string) []string {
	var endpoints []string
	seen := map[string]bool{}
	for _, page := range results {
		// URL 路径暗示 XML 端点
		lowerURL := strings.ToLower(page.URL)
		if strings.Contains(lowerURL, "xml") || strings.Contains(lowerURL, "soap") ||
			strings.Contains(lowerURL, "/api/") || strings.Contains(lowerURL, "feed") {
			if !seen[page.URL] {
				endpoints = append(endpoints, page.URL)
				seen[page.URL] = true
			}
		}
		// 响应 Content-Type 含 xml
		if headers, ok := responseHeaders[page.URL]; ok {
			if ct, ok := headers["Content-Type"]; ok {
				if strings.Contains(strings.ToLower(ct), "xml") {
					if !seen[page.URL] {
						endpoints = append(endpoints, page.URL)
						seen[page.URL] = true
					}
				}
			}
		}
	}
	return endpoints
}

// IsXMLAccepted 判断端点是否接受 XML 输入
func IsXMLAccepted(contentTypes []string) bool {
	for _, ct := range contentTypes {
		for _, accepted := range config.XXEContentTypes {
			if strings.Contains(ct, accepted) {
				return true
			}
		}
	}
	return false
}
