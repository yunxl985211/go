// unauth_access.go 实现未授权访问检测插件。
//
// 检测原理: 对常见敏感接口路径(如 /admin、/api/users、/api/v1/users、
// /api/settings、/swagger/v1/swagger.json 等)发送不带任何认证信息的请求,
// 检查响应是否返回 2xx 且包含敏感数据特征(如 user/email/token/admin 等)。
//
// 同时检查 ctx.URL 本身是否需要认证(发送无 Authorization 请求,若基线未
// 要求认证即返回数据,且响应包含敏感字段,则报告)。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// UnauthAccessPlugin 是未授权访问检测插件。
type UnauthAccessPlugin struct{}

// unauthPaths 是尝试的敏感路径列表(相对 ctx.URL 主机)。
var unauthPaths = []string{
	"/admin",
	"/admin/users",
	"/administrator",
	"/api",
	"/api/users",
	"/api/v1/users",
	"/api/v1/admin",
	"/api/v1/settings",
	"/api/v1/config",
	"/api/v2/users",
	"/api/admin",
	"/api/account",
	"/api/profile",
	"/api/me",
	"/api/keys",
	"/api/tokens",
	"/api/secrets",
	"/api/settings",
	"/api/config",
	"/api/debug",
	"/api/internal",
	"/api/private",
	"/api/user/list",
	"/users",
	"/user/list",
	"/manage",
	"/management",
	"/console",
	"/dashboard",
	"/actuator",
	"/actuator/env",
	"/actuator/heapdump",
	"/actuator/mappings",
	"/swagger/v1/swagger.json",
	"/swagger-ui/",
	"/v2/api-docs",
	"/v3/api-docs",
	"/graphql",
}

// unauthSensitiveKeywords 是响应中提示敏感数据的特征关键字。
var unauthSensitiveKeywords = []string{
	"\"email\"",
	"\"username\"",
	"\"password\"",
	"\"user_id\"",
	"\"userId\"",
	"\"access_token\"",
	"\"accessToken\"",
	"\"refresh_token\"",
	"\"api_key\"",
	"\"apiKey\"",
	"\"secret\"",
	"\"admin\"",
	"\"role\"",
	"\"permissions\"",
	"\"isAdmin\"",
	"\"is_admin\"",
	"\"phone\"",
	"\"mobile\"",
	"\"avatar\"",
	"\"created_at\"",
	"\"env\"",
	"\"datasource\"",
	"\"database\"",
	"\"spring\"",
	"\"swagger\"",
	"\"paths\"",
	"\"security-credentials\"",
	"\"ami-id\"",
}

// unauthStatusAccept 判断状态码是否视为"接口可访问"。
func unauthStatusAccept(code int) bool { return code >= 200 && code < 300 }

// init 注册未授权访问插件。
func init() {
	Register(&UnauthAccessPlugin{})
}

// Name 返回插件唯一名称。
func (p *UnauthAccessPlugin) Name() string { return "unauth-access" }

// Description 返回插件的可读描述。
func (p *UnauthAccessPlugin) Description() string {
	return "对常见敏感接口路径发送不带认证信息的请求,检查是否返回敏感数据,以检测未授权访问漏洞。"
}

// Category 返回插件分类。
func (p *UnauthAccessPlugin) Category() string { return "Unauth" }

// Severity 返回默认严重等级。
func (p *UnauthAccessPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *UnauthAccessPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行未授权访问检测。
func (p *UnauthAccessPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	baseURL := p.originBase(ctx.URL)
	if baseURL == "" {
		return nil, nil
	}
	headers := map[string]string{"Accept": "application/json,text/html;q=0.9"}
	var vulns []types.Vulnerability
	seen := make(map[string]bool)

	// 1. 先测 ctx.URL 本身。
	if resp, body, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers); err == nil {
		if unauthStatusAccept(resp.StatusCode) && containsAnyFold(body, unauthSensitiveKeywords) {
			key := "self:" + ctx.URL
			if !seen[key] {
				seen[key] = true
				vulns = append(vulns, p.buildVuln(ctx, ctx.URL, resp.StatusCode, body))
			}
		}
	}

	// 2. 枚举敏感路径。
	for _, path := range unauthPaths {
		if ctx.IsCancelled() {
			break
		}
		full := strings.TrimRight(baseURL, "/") + path
		if seen[full] {
			continue
		}
		resp, body, err := sendRequest(ctx, http.MethodGet, full, "", headers)
		if err != nil {
			logDebug(ctx, p.Name(), fmt.Sprintf("请求 %s 失败: %v", full, err))
			continue
		}
		// 排除 404 与 401/403。
		if !unauthStatusAccept(resp.StatusCode) {
			continue
		}
		if !containsAnyFold(body, unauthSensitiveKeywords) {
			continue
		}
		seen[full] = true
		vulns = append(vulns, p.buildVuln(ctx, full, resp.StatusCode, body))
	}
	return vulns, nil
}

// buildVuln 构造未授权访问漏洞记录。
func (p *UnauthAccessPlugin) buildVuln(ctx *scanner.ScanContext, url string, status int, body string) types.Vulnerability {
	idx := indexOfAnyFold(body, unauthSensitiveKeywords)
	snippet := ""
	if idx >= 0 {
		start := idx - 40
		if start < 0 {
			start = 0
		}
		end := idx + 120
		if end > len(body) {
			end = len(body)
		}
		snippet = truncateString(body[start:end], 200)
	}
	evidence := fmt.Sprintf("未携带任何认证信息请求 %s 返回状态码 %d 且响应包含敏感字段: %s",
		url, status, snippet)
	return newVuln(ctx, p.Name(),
		"未授权访问 (路径: "+url+")",
		"目标接口未校验认证即可返回敏感数据,可被攻击者直接访问获取用户、配置、凭据等信息。",
		evidence,
		"GET "+url,
		truncateString(body, 500),
		"对所有敏感接口强制认证与权限校验;使用 RBAC 或 ABAC 模型;敏感字段在响应中脱敏;最小化暴露的接口路径。",
		types.SeverityHigh)
}

// originBase 提取 URL 的协议+主机部分,用于拼接敏感路径。
func (p *UnauthAccessPlugin) originBase(rawURL string) string {
	idx := strings.Index(rawURL, "://")
	if idx < 0 {
		return ""
	}
	rest := rawURL[idx+3:]
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return rawURL
	}
	return rawURL[:idx+3+slash]
}
