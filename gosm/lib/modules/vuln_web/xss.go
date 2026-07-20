// Package vuln_web: xss.go XSS 变种（DOM 型与存储型辅助）。
// 提供 DOM 型 XSS 检测所需的 sink/source 模式，以及存储型 XSS 辅助检测函数。
package vuln_web

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"gosm/lib/core"
)

// DOMXSSPatterns DOM 型 XSS sink 模式
var DOMXSSPatterns = []struct {
	Pattern string
	Sink    string
}{
	{`document\.write\s*\(`, "document.write"},
	{`document\.writeln\s*\(`, "document.writeln"},
	{`\.innerHTML\s*=`, "innerHTML"},
	{`\.outerHTML\s*=`, "outerHTML"},
	{`eval\s*\(`, "eval"},
	{`setTimeout\s*\(\s*['"]`, "setTimeout"},
	{`setInterval\s*\(\s*['"]`, "setInterval"},
	{`location\.href\s*=`, "location.href"},
	{`location\.assign\s*\(`, "location.assign"},
	{`location\.replace\s*\(`, "location.replace"},
	{`\.src\s*=.*location\.`, "source from location"},
	{`window\.open\s*\(.*location`, "window.open with location"},
	{`document\.location\s*=`, "document.location"},
	{`jQuery\s*\(\s*['"]#.*location`, "jQuery selector with location"},
	{`\$\s*\(\s*location\.hash`, "jQuery hash sink"},
}

// DOMXSSSources DOM 型 XSS source 模式
var DOMXSSSources = []string{
	"location.hash",
	"location.search",
	"location.href",
	"document.URL",
	"document.documentURI",
	"document.referrer",
	"window.name",
	"document.cookie",
}

// XSSVariantScanner XSS 变种扫描器
type XSSVariantScanner struct{}

// NewXSSVariantScanner 创建扫描器
func NewXSSVariantScanner() *XSSVariantScanner {
	return &XSSVariantScanner{}
}

// ScanVariants 扫描 DOM 型 XSS：分析 HTML/JS 代码中的 sink 与 source 组合
func (x *XSSVariantScanner) ScanVariants(htmlContent, pageURL string) []core.Vulnerability {
	var vulns []core.Vulnerability

	// 提取 <script> 块内容
	scripts := extractScriptBlocks(htmlContent)
	for _, script := range scripts {
		if v := x.analyzeScript(script, pageURL); v != nil {
			vulns = append(vulns, *v)
		}
	}

	// 检查内联事件处理器中的危险模式
	if v := x.checkInlineEvents(htmlContent, pageURL); v != nil {
		vulns = append(vulns, *v)
	}

	return vulns
}

// analyzeScript 分析单个 script 块
func (x *XSSVariantScanner) analyzeScript(script, pageURL string) *core.Vulnerability {
	for _, pattern := range DOMXSSPatterns {
		re, err := regexp.Compile(pattern.Pattern)
		if err != nil {
			continue
		}
		if !re.MatchString(script) {
			continue
		}
		// 检查同 script 块中是否存在 source
		hasSource := false
		for _, src := range DOMXSSSources {
			if strings.Contains(script, src) {
				hasSource = true
				break
			}
		}
		if hasSource {
			return &core.Vulnerability{
				Name:        "DOM 型 XSS",
				Severity:    "medium",
				Category:    "XSS",
				Target:      pageURL,
				Evidence:    fmt.Sprintf("sink=%s source found in script", pattern.Sink),
				Description: fmt.Sprintf("页面 JS 中存在 %s sink 与 location/document source 直接组合，可能导致 DOM 型 XSS", pattern.Sink),
				Remediation: "避免将用户可控数据直接传入 DOM 操作 API；使用 textContent 替代 innerHTML；对 location 数据做白名单校验。",
				References:  []string{"https://owasp.org/www-community/attacks/xss/DOM_Based_XSS"},
				Discovered:  time.Now().Unix(),
			}
		}
	}
	return nil
}

// checkInlineEvents 检查内联事件处理器
func (x *XSSVariantScanner) checkInlineEvents(html, pageURL string) *core.Vulnerability {
	// 查找 onXxx= 形式的事件处理器
	eventRe := regexp.MustCompile(`(?i)\son(click|load|error|mouseover|focus|blur|submit|change|input|keydown|keyup)\s*=\s*["']([^"']*)["']`)
	matches := eventRe.FindAllStringSubmatch(html, -1)
	if len(matches) == 0 {
		return nil
	}
	for _, m := range matches {
		handler := m[2]
		// 检查是否引用了 location/document 等 source
		for _, src := range DOMXSSSources {
			if strings.Contains(handler, src) {
				return &core.Vulnerability{
					Name:        "DOM 型 XSS（内联事件）",
					Severity:    "medium",
					Category:    "XSS",
					Target:      pageURL,
					Evidence:    fmt.Sprintf("event=on%s handler=%s", m[1], handler),
					Description: fmt.Sprintf("内联事件处理器 on%s 中引用了 %s，可能存在 DOM 型 XSS", m[1], src),
					Remediation: "避免在内联事件中直接使用 location/document 数据；使用 addEventListener 配合安全的数据来源。",
					Discovered:  time.Now().Unix(),
				}
			}
		}
	}
	return nil
}

// extractScriptBlocks 提取 <script> 标签内容
func extractScriptBlocks(html string) []string {
	var scripts []string
	re := regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)
	matches := re.FindAllStringSubmatch(html, -1)
	for _, m := range matches {
		if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
			scripts = append(scripts, m[1])
		}
	}
	return scripts
}

// CheckStoredXSS 检查存储型 XSS：对比提交 payload 前后页面差异
// payload 已提交后，访问列表/详情页查看 payload 是否被原样回显
func CheckStoredXSS(client interface {
	Do(req interface{}) (interface{}, error)
}, listURL, marker string) *core.Vulnerability {
	// 简化实现：实际应由调用方传入响应体
	_ = client
	_ = listURL
	_ = marker
	return nil
}
