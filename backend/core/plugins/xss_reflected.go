// xss_reflected.go 实现反射型 XSS 检测插件。
//
// 检测原理: 向查询参数注入带唯一随机标记的 XSS payload
// (如 <script>alert(MARKER)</script>),检查响应中是否原样或近似反射
// 该标记与 payload 关键片段。若 payload 未经过滤直接进入响应 HTML,
// 则存在反射型 XSS 漏洞。
//
// Payload 优先从内嵌字典(embed/payloads/xss.txt)加载,失败时回退到内置候选集。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
	"shadowless/backend/utils"
)

// ReflectedXSSPlugin 是反射型 XSS 检测插件。
type ReflectedXSSPlugin struct{}

// xssFallbackPayloads 是从内嵌字典加载失败时使用的回退 payload。
// 占位 {m} 会在运行时被替换为唯一随机标记。
var xssFallbackPayloads = []string{
	"<script>alert({m})</script>",
	"<img src=x onerror=alert({m})>",
	"<svg onload=alert({m})>",
	"\"><script>alert({m})</script>",
	"'><script>alert({m})</script>",
	"<iframe src=javascript:alert({m})>",
	"<body onload=alert({m})>",
	"<details open ontoggle=alert({m})>",
}

// xssMaxPayloads 限制单参数测试 payload 数量上限,避免请求数爆炸。
const xssMaxPayloads = 10

// init 注册反射型 XSS 插件。
func init() {
	Register(&ReflectedXSSPlugin{})
}

// Name 返回插件唯一名称。
func (p *ReflectedXSSPlugin) Name() string { return "xss-reflected" }

// Description 返回插件的可读描述。
func (p *ReflectedXSSPlugin) Description() string {
	return "向查询参数注入带唯一标记的 XSS payload,检查响应中是否原样反射,以检测反射型 XSS 漏洞。"
}

// Category 返回插件分类。
func (p *ReflectedXSSPlugin) Category() string { return "XSS" }

// Severity 返回默认严重等级。
func (p *ReflectedXSSPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *ReflectedXSSPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行反射型 XSS 检测。
func (p *ReflectedXSSPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	payloads := p.selectPayloads()
	logDebug(ctx, p.Name(), fmt.Sprintf("已加载 %d 条 XSS payload,将测试 %d 个参数", len(payloads), len(params)))

	var vulns []types.Vulnerability
	seen := make(map[string]bool)
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}

	for key, vals := range params {
		if ctx.IsCancelled() {
			break
		}
		if len(vals) == 0 {
			vals = []string{""}
		}
		for _, val := range vals {
			found := false
			for _, raw := range payloads {
				if ctx.IsCancelled() {
					break
				}
				marker := utils.RandomString(8)
				payload := strings.ReplaceAll(raw, "{m}", marker)
				injected := withQueryParam(ctx.URL, key, val+payload)
				resp, body, err := sendRequest(ctx, http.MethodGet, injected, "", headers)
				if err != nil {
					logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
					continue
				}
				if !strings.Contains(body, marker) {
					continue
				}
				// 标记已反射。进一步检查 payload 关键片段是否也未被转义。
				reflected := p.extractReflected(body, marker, payload)
				if reflected == "" {
					continue
				}
				sig := fmt.Sprintf("%s|%s", key, reflected)
				if seen[sig] {
					continue
				}
				seen[sig] = true
				evidence := fmt.Sprintf("参数 %q 注入 %q 后响应(状态码 %d)包含未转义标记 %q,反射片段: %q",
					key, payload, resp.StatusCode, marker, truncateString(reflected, 100))
				vulns = append(vulns, newVuln(ctx, p.Name(),
					"反射型 XSS (参数: "+key+")",
					"目标参数在响应 HTML 中原样反射了注入的脚本片段,可在受害者浏览器中执行任意 JavaScript,导致会话劫持、钓鱼等。",
					evidence,
					"GET "+injected,
					truncateString(body, 500),
					"对所有用户输入进行 HTML 上下文敏感的输出编码;使用 CSP 限制脚本来源;启用 HttpOnly 与 SameSite Cookie 属性。",
					types.SeverityHigh))
				found = true
				break
			}
			if found {
				break
			}
		}
	}
	return vulns, nil
}

// selectPayloads 从内嵌字典加载 XSS payload,缺失 {m} 占位的会自动追加。
// 数量超过上限时截断。
func (p *ReflectedXSSPlugin) selectPayloads() []string {
	loaded := getGenerator().GetPayloads("XSS")
	out := make([]string, 0, len(loaded))
	for _, pl := range loaded {
		if strings.Contains(pl, "{m}") {
			out = append(out, pl)
		} else if strings.Contains(pl, "alert(1)") {
			out = append(out, strings.ReplaceAll(pl, "alert(1)", "alert({m})"))
		} else {
			out = append(out, pl+"<!--{m}-->")
		}
		if len(out) >= xssMaxPayloads {
			break
		}
	}
	if len(out) == 0 {
		return xssFallbackPayloads
	}
	return out
}

// extractReflected 在 body 中查找 marker 出现的位置,返回其上下文片段。
// 若 marker 周围包含 payload 标签特征(如 <script>、onerror=),视为有效反射;
// 若 marker 被拆散或被转义(如 &lt;script&gt;),返回空串。
func (p *ReflectedXSSPlugin) extractReflected(body, marker, payload string) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return ""
	}
	start := idx - 80
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + 80
	if end > len(body) {
		end = len(body)
	}
	snippet := body[start:end]
	// 检查是否包含 payload 关键字,以排除标记被反射但 payload 被过滤的情况。
	lower := strings.ToLower(snippet)
	keywords := []string{"<script", "onerror", "onload", "<img", "<svg", "<iframe", "<body", "javascript:", "ontoggle", "<details"}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return snippet
		}
	}
	return ""
}
