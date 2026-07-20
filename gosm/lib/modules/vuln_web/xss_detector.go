// Package vuln_web: xss_detector.go 反射型 XSS 检测。
// 注入测试向量并检查响应是否原样回显，识别未过滤的输出点。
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

// XSSDetector 反射型 XSS 检测器
type XSSDetector struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
	marker    string
}

// NewXSSDetector 创建 XSS 检测器
func NewXSSDetector(timeout time.Duration) *XSSDetector {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &XSSDetector{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
		marker:    "gosm" + "xss" + "marker", // 唯一标记，用于在响应中定位 payload
	}
}

// Detect 对目标 URL 执行 XSS 检测
func (x *XSSDetector) Detect(target string) ([]core.Vulnerability, error) {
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
		if v := x.detectReflectedXSS(target, param); v != nil {
			vulns = append(vulns, *v)
		}
	}
	return vulns, nil
}

// detectReflectedXSS 反射型 XSS 检测
func (x *XSSDetector) detectReflectedXSS(target, param string) *core.Vulnerability {
	for _, vector := range config.XSSVectors {
		// 构造带 marker 的 payload
		payload := strings.Replace(vector, "XSS", x.marker, 1)
		if !strings.Contains(vector, "XSS") {
			payload = vector + x.marker
		}

		body, _, err := x.inject(target, param, payload)
		if err != nil || body == "" {
			continue
		}

		// 检查 marker 是否原样出现在响应中（说明未做转义）
		if strings.Contains(body, payload) || strings.Contains(body, x.marker) {
			// 进一步判断上下文：是否位于 HTML/JS 可执行位置
			context := x.findContext(body, x.marker)
			if context == "html" || context == "attr" || context == "js" || context == "raw" {
				return &core.Vulnerability{
					Name:        "反射型 XSS",
					Severity:    "high",
					Category:    "XSS",
					Target:      target,
					Evidence:    fmt.Sprintf("param=%s payload=%s context=%s", param, payload, context),
					Description: fmt.Sprintf("参数 %s 未对输出进行转义，存在反射型 XSS（上下文：%s），可被用于 cookie 窃取、会话劫持等", param, context),
					Remediation: "对所有用户输入进行 HTML 实体编码；使用 CSP 头限制脚本来源；启用 HttpOnly 与 Secure Cookie 属性。",
					References:  []string{"https://owasp.org/www-community/attacks/xss/"},
					Discovered:  time.Now().Unix(),
				}
			}
		}
	}
	return nil
}

// inject 注入并获取响应
func (x *XSSDetector) inject(target, param, payload string) (string, int, error) {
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
	req.Header.Set("User-Agent", x.userAgent)

	resp, err := x.client.Do(req)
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

// findContext 查找 marker 在响应中的上下文
func (x *XSSDetector) findContext(body, marker string) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return "none"
	}
	// 取 marker 前后 50 字符判断上下文
	start := idx - 50
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + 50
	if end > len(body) {
		end = len(body)
	}
	context := body[start:end]

	// 检查是否在 <script> 块中
	if strings.Contains(context[:idx-start], "<script") {
		return "js"
	}
	// 检查是否在 HTML 属性中
	if strings.Contains(context[:idx-start], "=\"") || strings.Contains(context[:idx-start], "='") {
		return "attr"
	}
	// 检查是否在 HTML 标签外（直接显示文本）
	if strings.Contains(context, ">"+marker) || strings.HasPrefix(context, marker) {
		return "html"
	}
	// 默认视为 raw
	return "raw"
}

// DetectForms 对表单进行 XSS 检测
func (x *XSSDetector) DetectForms(forms []FormInfo) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, form := range forms {
		for _, field := range form.Fields {
			if field.Type == "submit" || field.Type == "button" || field.Name == "" {
				continue
			}
			target := form.Action
			if target == "" {
				target = form.SourceURL
			}
			testURL := fmt.Sprintf("%s?%s=test", target, url.QueryEscape(field.Name))
			if found, _ := x.Detect(testURL); len(found) > 0 {
				vulns = append(vulns, found...)
			}
		}
	}
	return vulns
}
