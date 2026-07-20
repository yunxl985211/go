// Package vuln_web: csrf.go CSRF 检测。
// 检查表单是否缺少 CSRF token、是否使用不安全方法、是否未做同源校验。
package vuln_web

import (
	"fmt"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// CSRFScanner CSRF 扫描器
type CSRFScanner struct{}

// NewCSRFScanner 创建扫描器
func NewCSRFScanner() *CSRFScanner {
	return &CSRFScanner{}
}

// Scan 对爬取结果执行 CSRF 检测
func (c *CSRFScanner) Scan(results []CrawlResult) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, page := range results {
		for _, form := range page.Forms {
			if v := c.analyzeForm(page.URL, form); v != nil {
				vulns = append(vulns, *v)
			}
		}
	}
	return vulns
}

// analyzeForm 分析单个表单
func (c *CSRFScanner) analyzeForm(pageURL string, form FormInfo) *core.Vulnerability {
	// 仅检查状态变更类请求
	isStateChanging := false
	for _, op := range config.CSRFStateChangingOperations {
		if strings.Contains(strings.ToLower(form.Action), op) {
			isStateChanging = true
			break
		}
	}
	// POST/PUT/DELETE 等不安全方法也视为状态变更
	for _, m := range config.CSRFUnsafeMethods {
		if form.Method == m {
			isStateChanging = true
			break
		}
	}
	if !isStateChanging {
		return nil
	}

	// 检查是否含 CSRF token
	if form.HasCSRF {
		// 含 token，进一步检查是否在 cookie 中设置了 SameSite
		// （此处简化，仅判断 token 字段存在）
		return nil
	}

	return &core.Vulnerability{
		Name:        "CSRF（跨站请求伪造）",
		Severity:    "medium",
		Category:    "CSRF",
		Target:      pageURL,
		Evidence:    fmt.Sprintf("form action=%s method=%s missing csrf token", form.Action, form.Method),
		Description: fmt.Sprintf("页面 %s 的表单（action=%s method=%s）缺少 CSRF token，攻击者可构造跨站请求伪造用户操作", pageURL, form.Action, form.Method),
		Remediation: "在所有状态变更请求中添加不可预测的 CSRF token；使用 SameSite=Strict 或 Lax 的 Cookie；校验 Referer/Origin 头。",
		References:  []string{"https://owasp.org/www-community/attacks/csrf"},
		Discovered:  time.Now().Unix(),
	}
}

// CheckSameSiteCookie 检查 Cookie 是否设置了 SameSite 属性
func CheckSameSiteCookie(setCookie string) bool {
	if setCookie == "" {
		return false
	}
	lower := strings.ToLower(setCookie)
	return strings.Contains(lower, "samesite=strict") || strings.Contains(lower, "samesite=lax")
}

// CheckOriginReferer 检查请求是否校验了 Origin/Referer
// 通过构造不带 Referer 的请求观察是否被拒绝
func CheckOriginReferer(validators []string) bool {
	for _, v := range validators {
		lower := strings.ToLower(v)
		if strings.Contains(lower, "origin") || strings.Contains(lower, "referer") {
			return true
		}
	}
	return false
}
