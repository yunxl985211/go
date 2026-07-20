// Package vuln_web: ssrf.go SSRF 检测。
// 通过向可疑参数注入内网回环探针，判断目标是否发起外部请求（DNS/HTTP 回连）。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// SSRFScanner SSRF 扫描器
type SSRFScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewSSRFScanner 创建扫描器
func NewSSRFScanner(timeout time.Duration) *SSRFScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &SSRFScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对目标 URL 执行 SSRF 检测
func (s *SSRFScanner) Scan(target string) ([]core.Vulnerability, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	if len(params) == 0 {
		return nil, nil
	}

	var vulns []core.Vulnerability
	for param := range params {
		// 仅对疑似 URL 参数进行测试（参数名提示）
		if !isURLParam(param) {
			continue
		}
		if v := s.detectSSRF(target, param); v != nil {
			vulns = append(vulns, *v)
		}
	}
	return vulns, nil
}

// isURLParam 判断参数名是否疑似 URL 参数
func isURLParam(param string) bool {
	lower := strings.ToLower(param)
	urlHints := []string{"url", "uri", "redirect", "next", "target", "src", "source", "img", "image", "file", "fetch", "proxy", "callback", "host"}
	for _, h := range urlHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// detectSSRF SSRF 检测：注入内网/回环地址
func (s *SSRFScanner) detectSSRF(target, param string) *core.Vulnerability {
	for _, payload := range config.SSRFPayloads {
		body, status, err := s.inject(target, param, payload)
		if err != nil || body == "" {
			continue
		}
		// 响应中包含内网服务特征
		for _, pattern := range config.SSRFIndicatorPatterns {
			if strings.Contains(body, pattern) {
				return &core.Vulnerability{
					Name:        "SSRF（服务端请求伪造）",
					Severity:    "high",
					Category:    "SSRF",
					Target:      target,
					Evidence:    fmt.Sprintf("param=%s payload=%s status=%d indicator=%s", param, payload, status, pattern),
					Description: fmt.Sprintf("参数 %s 存在 SSRF：注入内网地址 %s 后响应包含内网服务特征 %s", param, payload, pattern),
					Remediation: "对用户输入的 URL 做白名单校验；禁止访问内网地址（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、127.0.0.0/8）；禁用不必要的协议重定向。",
					References:  []string{"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"},
					Discovered:  time.Now().Unix(),
				}
			}
		}
		// 状态码 200 且响应与基准不同也可能提示 SSRF
		if status == 200 && hasInternalContent(body) {
			return &core.Vulnerability{
				Name:        "SSRF（疑似）",
				Severity:    "medium",
				Category:    "SSRF",
				Target:      target,
				Evidence:    fmt.Sprintf("param=%s payload=%s status=%d", param, payload, status),
				Description: fmt.Sprintf("参数 %s 可能存在 SSRF：注入内网地址后响应疑似来自内网服务", param),
				Remediation: "对 URL 参数做白名单校验；禁止访问内网地址段。",
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// hasInternalContent 判断响应是否含内网服务特征
func hasInternalContent(body string) bool {
	lower := strings.ToLower(body)
	hints := []string{
		"localhost", "127.0.0.1", "192.168.", "10.", "172.",
		"metadata.google", "169.254.169.254", "amazonaws",
		"etcd", "kubernetes", "consul", "redis", "mongodb",
	}
	for _, h := range hints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// inject 注入并获取响应
func (s *SSRFScanner) inject(target, param, payload string) (string, int, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", 0, err
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()

	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return "", 0, err
	}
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
