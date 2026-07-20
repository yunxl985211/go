// Package vuln_web: sql_injection.go SQL 注入主检测。
// 实现基于错误、布尔盲注、时间盲注三种检测技术，使用 lib/config 预定义 payload。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// SQLInjectionScanner SQL 注入扫描器
type SQLInjectionScanner struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewSQLInjectionScanner 创建扫描器
func NewSQLInjectionScanner(timeout time.Duration) *SQLInjectionScanner {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &SQLInjectionScanner{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Scan 对目标 URL 执行 SQL 注入检测
// target 可为单 URL 或带参数的 URL；扫描器会自动在每个参数上注入测试 payload
func (s *SQLInjectionScanner) Scan(target string) ([]core.Vulnerability, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}

	var vulns []core.Vulnerability
	params := u.Query()
	if len(params) == 0 {
		return nil, nil
	}

	for param := range params {
		original := params.Get(param)

		// 1. 基于错误的检测
		if v := s.detectErrorBased(target, param, original); v != nil {
			vulns = append(vulns, *v)
		}

		// 2. 布尔盲注
		if v := s.detectBooleanBased(target, param, original); v != nil {
			vulns = append(vulns, *v)
		}

		// 3. 时间盲注
		if v := s.detectTimeBased(target, param, original); v != nil {
			vulns = append(vulns, *v)
		}
	}

	if len(vulns) == 0 {
		return nil, nil
	}
	return vulns, nil
}

// detectErrorBased 基于错误的检测
func (s *SQLInjectionScanner) detectErrorBased(target, param, original string) *core.Vulnerability {
	for _, payload := range config.SQLErrorBasedPayloads {
		body, status, err := s.injectAndFetch(target, param, payload)
		if err != nil || body == "" {
			continue
		}
		_ = status
		for _, pattern := range config.SQLErrorPatterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			if re.MatchString(body) {
				return &core.Vulnerability{
					Name:        "SQL 注入（基于错误）",
					Severity:    "high",
					Category:    "SQLi",
					Target:      target,
					Evidence:    fmt.Sprintf("param=%s payload=%s matched=%s", param, payload, pattern),
					Description: fmt.Sprintf("参数 %s 存在 SQL 注入（基于错误回显），响应匹配 SQL 错误特征 %s", param, pattern),
					Remediation: "使用参数化查询/预编译语句；对所有用户输入进行转义与类型校验；部署 WAF 规则拦截 SQL 注入 payload。",
					References:  []string{"https://owasp.org/www-community/attacks/SQL_Injection"},
					Discovered:  time.Now().Unix(),
				}
			}
		}
	}
	return nil
}

// detectBooleanBased 布尔盲注
func (s *SQLInjectionScanner) detectBooleanBased(target, param, original string) *core.Vulnerability {
	for _, pair := range config.SQLBooleanPayloads {
		trueBody, _, errTrue := s.injectAndFetch(target, param, pair.True)
		if errTrue != nil {
			continue
		}
		falseBody, _, errFalse := s.injectAndFetch(target, param, pair.False)
		if errFalse != nil {
			continue
		}
		if trueBody == "" || falseBody == "" {
			continue
		}
		if trueBody != falseBody {
			return &core.Vulnerability{
				Name:        "SQL 注入（布尔盲注）",
				Severity:    "high",
				Category:    "SQLi",
				Target:      target,
				Evidence:    fmt.Sprintf("param=%s truePayload=%s falsePayload=%s 响应差异", param, pair.True, pair.False),
				Description: fmt.Sprintf("参数 %s 存在布尔盲注：注入真假条件后响应内容存在差异", param),
				Remediation: "使用参数化查询；避免在响应中泄露查询结果差异；统一错误页面。",
				References:  []string{"https://owasp.org/www-community/attacks/Blind_SQL_Injection"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// detectTimeBased 时间盲注
func (s *SQLInjectionScanner) detectTimeBased(target, param, original string) *core.Vulnerability {
	// 基准响应时间
	baseStart := time.Now()
	_, _, _ = s.injectAndFetch(target, param, original)
	baseElapsed := time.Since(baseStart)

	for _, payload := range config.SQLTimeBasedPayloads {
		start := time.Now()
		_, _, err := s.injectAndFetch(target, param, payload)
		elapsed := time.Since(start)
		if err != nil {
			continue
		}
		// 若响应延迟显著超过基准 + 4 秒，判定为时间盲注
		if elapsed > baseElapsed+4*time.Second {
			return &core.Vulnerability{
				Name:        "SQL 注入（时间盲注）",
				Severity:    "high",
				Category:    "SQLi",
				Target:      target,
				Evidence:    fmt.Sprintf("param=%s payload=%s delay=%s", param, payload, elapsed),
				Description: fmt.Sprintf("参数 %s 存在时间盲注：注入 SLEEP/WAITFOR 后响应延迟 %v", param, elapsed),
				Remediation: "使用参数化查询；对时间函数调用进行过滤；监控异常响应时间。",
				References:  []string{"https://owasp.org/www-community/attacks/Blind_SQL_Injection"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// injectAndFetch 在指定参数上注入 payload 并获取响应
func (s *SQLInjectionScanner) injectAndFetch(target, param, payload string) (string, int, error) {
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

// ScanForms 对爬取到的表单执行 SQL 注入检测
func (s *SQLInjectionScanner) ScanForms(forms []FormInfo) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, form := range forms {
		if form.Method == "" {
			form.Method = "GET"
		}
		for _, field := range form.Fields {
			if field.Type == "submit" || field.Type == "button" || field.Name == "" {
				continue
			}
			target := form.Action
			if target == "" {
				target = form.SourceURL
			}
			// 构造带参数 URL
			testURL := fmt.Sprintf("%s?%s=test", target, url.QueryEscape(field.Name))
			if found, _ := s.Scan(testURL); len(found) > 0 {
				vulns = append(vulns, found...)
			}
		}
	}
	return vulns
}

// HasSQLKeywords 简单判断字符串中是否含 SQL 关键字（用于二次确认）
func HasSQLKeywords(s string) bool {
	lower := strings.ToLower(s)
	for _, kw := range config.SQLInjectionKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
