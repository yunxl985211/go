// open_redirect.go 实现开放重定向检测插件。
//
// 检测原理: 在疑似重定向参数(如 url/redirect/next/return 等)中注入
// 外部域名 (https://evil.com、//evil.com、//evil.com.attacker.example/ 等),
// 检查响应 Location 头是否指向外部域。
//
// 由于 http.Client 默认会跟随 3xx 重定向,本插件使用不跟随重定向的请求方式
// 直接观察首个 3xx 响应的 Location 头。
package plugins

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// OpenRedirectPlugin 是开放重定向检测插件。
type OpenRedirectPlugin struct{}

// openRedirectPayloads 是注入外部域的 payload 集合。
var openRedirectPayloads = []string{
	"https://evil.example.com/",
	"//evil.example.com/",
	"http://evil.example.com/",
	"//evil.example.com.attacker.example/",
	"https:evil.example.com",
	"\\\\evil.example.com\\",
	"/\\/evil.example.com/",
	"//evil%2eexample.com/",
	"https://evil.example.com/%2f%2f",
	"javascript:alert(document.domain)",
}

// openRedirectHost 是注入的外部域,用于 Location 头比对。
const openRedirectHost = "evil.example.com"

// init 注册开放重定向插件。
func init() {
	Register(&OpenRedirectPlugin{})
}

// Name 返回插件唯一名称。
func (p *OpenRedirectPlugin) Name() string { return "open-redirect" }

// Description 返回插件的可读描述。
func (p *OpenRedirectPlugin) Description() string {
	return "向疑似重定向参数注入外部域名,检查响应 Location 头是否指向外部域,以检测开放重定向漏洞。"
}

// Category 返回插件分类。
func (p *OpenRedirectPlugin) Category() string { return "OpenRedirect" }

// Severity 返回默认严重等级。
func (p *OpenRedirectPlugin) Severity() types.Severity { return types.SeverityMedium }

// SupportedServices 返回支持的服务列表。
func (p *OpenRedirectPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行开放重定向检测。
func (p *OpenRedirectPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	targets := p.findRedirectParams(params)
	if len(targets) == 0 {
		// 若无显式重定向参数,跳过检测以避免误报。
		logDebug(ctx, p.Name(), "未识别到重定向类参数,跳过")
		return nil, nil
	}
	logDebug(ctx, p.Name(), fmt.Sprintf("识别到 %d 个重定向类参数", len(targets)))

	var vulns []types.Vulnerability
	seen := make(map[string]bool)
	headers := map[string]string{
		"Accept":             "text/html,application/json;q=0.9",
		"X-Scanner-Intent":   "open-redirect-check",
	}

	for _, key := range targets {
		if ctx.IsCancelled() {
			break
		}
		for _, payload := range openRedirectPayloads {
			if ctx.IsCancelled() {
				break
			}
			injected := withQueryParam(ctx.URL, key, payload)
			resp, body, err := sendRequestNoRedirect(ctx, http.MethodGet, injected, "", headers)
			if err != nil {
				logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
				continue
			}
			if resp.StatusCode < 300 || resp.StatusCode >= 400 {
				continue
			}
			location := headerValue(resp, "Location")
			if location == "" {
				continue
			}
			// Location 指向注入的外部域 → 高置信度漏洞。
			if !p.isExternalLocation(location) {
				continue
			}
			sig := fmt.Sprintf("%s|%s|%s", key, payload, location)
			if seen[sig] {
				continue
			}
			seen[sig] = true
			evidence := fmt.Sprintf("参数 %q 注入 %q 后响应(状态码 %d)Location 头指向外部: %q",
				key, payload, resp.StatusCode, location)
			vulns = append(vulns, newVuln(ctx, p.Name(),
				"开放重定向 (参数: "+key+")",
				"目标参数控制了服务端 3xx 重定向目标且未对外部域做白名单校验,可被用于钓鱼跳转、SSO 信任链劫持等。",
				evidence,
				"GET "+injected,
				truncateString(body, 200),
				"对重定向目标做严格白名单校验;禁止跨域重定向;只允许相对路径或预定义的内部主机名。",
				types.SeverityMedium))
			break
		}
	}
	return vulns, nil
}

// findRedirectParams 从查询参数中识别疑似重定向类参数。
func (p *OpenRedirectPlugin) findRedirectParams(params map[string][]string) []string {
	var out []string
	for k := range params {
		if isRedirectParam(k) {
			out = append(out, k)
		}
	}
	return out
}

// isExternalLocation 判断 Location 头是否指向外部域(包含 openRedirectHost)。
// 同时排除相对路径(以 / 开头但不以 // 开头)。
func (p *OpenRedirectPlugin) isExternalLocation(location string) bool {
	if location == "" {
		return false
	}
	if strings.Contains(location, openRedirectHost) {
		return true
	}
	// 协议相对 URL "//evil.example.com/" 也视为外部。
	if strings.HasPrefix(location, "//") {
		return true
	}
	// 解析 URL,若 host 与目标 host 不同也视为外部(更通用的检测)。
	if u, err := url.Parse(location); err == nil && u.Host != "" {
		return true
	}
	return false
}
