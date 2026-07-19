// csrf_detector.go 实现 CSRF (跨站请求伪造) 检测插件。
//
// 检测原理:
//  1. 检查目标 URL 在 GET 响应中渲染的表单是否包含 CSRF token 字段
//     (如 csrf_token、_token、authenticity_token、__RequestVerificationToken 等);
//  2. 对关键操作(POST/PUT/DELETE)发送不带 CSRF token 与 Referer/Origin 的请求,
//     若服务端接受(2xx 且响应无错误提示),则判定存在 CSRF 漏洞;
//  3. 同时检查 Cookie 是否设置了 SameSite 属性,未设置视为风险。
package plugins

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// CSRFDetectorPlugin 是 CSRF 检测插件。
type CSRFDetectorPlugin struct{}

// csrfTokenFieldPatterns 是表单中常见的 CSRF token 字段名(正则)。
var csrfTokenFieldPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)name=["']?(csrf[_-]?)?token["']?`),
	regexp.MustCompile(`(?i)name=["']?_token["']?`),
	regexp.MustCompile(`(?i)name=["']?authenticity_token["']?`),
	regexp.MustCompile(`(?i)name=["']?__RequestVerificationToken["']?`),
	regexp.MustCompile(`(?i)name=["']?csrfmiddlewaretoken["']?`),
	regexp.MustCompile(`(?i)name=["']?anticsrf["']?`),
	regexp.MustCompile(`(?i)name=["']?_csrf["']?`),
	regexp.MustCompile(`(?i)name=["']?xsrf[_-]?token["']?`),
	regexp.MustCompile(`(?i)meta[^>]+name=["']?csrf[_-]?token["']?`),
}

// csrfFormPattern 匹配 <form> 标签及其 method 属性。
var csrfFormPattern = regexp.MustCompile(`(?is)<form[^>]*>`)

// csrfPostFormPattern 匹配 POST 表单。
var csrfPostFormPattern = regexp.MustCompile(`(?is)<form[^>]+method=["']?post["']?[^>]*>`)

// csrfErrorSignatures 是无 token 请求被拒绝时响应中的错误特征。
var csrfErrorSignatures = []string{
	"csrf", "csrftoken", "csrf token", "cross-site request forgery",
	"invalid csrf", "missing csrf", "csrf verification failed",
	"request verification token", "anti-forgery", "antiforgery",
	"invalid token", "token mismatch", "token expired",
}

// init 注册 CSRF 检测插件。
func init() {
	Register(&CSRFDetectorPlugin{})
}

// Name 返回插件唯一名称。
func (p *CSRFDetectorPlugin) Name() string { return "csrf-detector" }

// Description 返回插件的可读描述。
func (p *CSRFDetectorPlugin) Description() string {
	return "检查表单是否包含 CSRF token,以及关键操作(POST/PUT/DELETE)是否要求 CSRF token 与 SameSite Cookie。"
}

// Category 返回插件分类。
func (p *CSRFDetectorPlugin) Category() string { return "CSRF" }

// Severity 返回默认严重等级。
func (p *CSRFDetectorPlugin) Severity() types.Severity { return types.SeverityMedium }

// SupportedServices 返回支持的服务列表。
func (p *CSRFDetectorPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行 CSRF 检测。
func (p *CSRFDetectorPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	resp, body, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("GET 请求失败: %v", err))
		return nil, nil
	}

	var vulns []types.Vulnerability

	// 1. 若响应中存在 POST 表单,检查是否含 CSRF token。
	hasForm := csrfFormPattern.MatchString(body)
	hasPostForm := csrfPostFormPattern.MatchString(body)
	if hasForm {
		if !p.hasCSRFToken(body) {
			// 仅 POST 表单缺失 token 才视为高危。
			if hasPostForm {
				evidence := fmt.Sprintf("响应(状态码 %d)包含 POST 表单但未发现 CSRF token 字段", resp.StatusCode)
				vulns = append(vulns, newVuln(ctx, p.Name(),
					"POST 表单缺少 CSRF Token",
					"目标表单在 POST 提交时未携带 CSRF token,可被恶意站点伪造用户提交,执行如改密、转账等敏感操作。",
					evidence,
					"GET "+ctx.URL,
					truncateString(p.extractFirstForm(body), 500),
					"在所有状态变更表单中添加 CSRF token;服务端在处理 POST/PUT/DELETE 时强制校验 token;使用 SameSite=Strict/Lax 的 Cookie。",
					types.SeverityMedium))
			} else {
				// GET 表单缺失 token 通常无 CSRF 风险,跳过。
				logDebug(ctx, p.Name(), "GET 表单无 CSRF token,但非状态变更操作,跳过")
			}
		}
	}

	// 2. 主动测试: 发送不带 token 的 POST 请求,检查是否被接受。
	if vuln := p.probePOSTWithoutToken(ctx, body); vuln != nil {
		vulns = append(vulns, *vuln)
	}

	// 3. 检查 Cookie 的 SameSite 属性。
	if vuln := p.checkSameSite(ctx, resp); vuln != nil {
		vulns = append(vulns, *vuln)
	}

	return vulns, nil
}

// hasCSRFToken 检查响应中是否包含 CSRF token 字段或 meta 标签。
func (p *CSRFDetectorPlugin) hasCSRFToken(body string) bool {
	for _, re := range csrfTokenFieldPatterns {
		if re.MatchString(body) {
			return true
		}
	}
	return false
}

// extractFirstForm 抽取响应中首个 <form> 标签的内容片段用于证据展示。
func (p *CSRFDetectorPlugin) extractFirstForm(body string) string {
	idx := strings.Index(strings.ToLower(body), "<form")
	if idx < 0 {
		return ""
	}
	end := idx + 600
	if end > len(body) {
		end = len(body)
	}
	return body[idx:end]
}

// probePOSTWithoutToken 发送不带 CSRF token 与 Origin/Referer 的 POST 请求,
// 若被接受且无错误提示,返回漏洞记录。
func (p *CSRFDetectorPlugin) probePOSTWithoutToken(ctx *scanner.ScanContext, getBody string) *types.Vulnerability {
	// 若 GET 响应没有表单或表单已带 token,跳过主动测试。
	if !csrfFormPattern.MatchString(getBody) {
		return nil
	}
	if p.hasCSRFToken(getBody) {
		return nil
	}
	headers := map[string]string{
		"Accept":       "application/json,text/html;q=0.9",
		"Content-Type": "application/x-www-form-urlencoded",
	}
	// 提交一个明显的测试字段,触发服务端处理。
	body := "probe=cs" + "rf-check"
	resp, respBody, err := sendRequest(ctx, http.MethodPost, ctx.URL, body, headers)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("POST 测试请求失败: %v", err))
		return nil
	}
	// 接受条件: 2xx 且响应无 CSRF 错误提示。
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	if containsAnyFold(respBody, csrfErrorSignatures) {
		return nil
	}
	evidence := fmt.Sprintf("无 CSRF token 提交 POST 到 %s 被接受(状态码 %d),响应未提示 CSRF 错误", ctx.URL, resp.StatusCode)
	vuln := newVuln(ctx, p.Name(),
		"CSRF (POST 接口未校验 Token)",
		"目标 POST 接口未校验 CSRF token,可被恶意站点伪造用户提交,执行如改密、转账等敏感操作。",
		evidence,
		fmt.Sprintf("POST %s\n%s", ctx.URL, body),
		truncateString(respBody, 500),
		"在所有状态变更接口强制校验 CSRF token;使用 SameSite=Strict/Lax 的 Cookie;敏感操作要求二次确认或验证码。",
		types.SeverityMedium)
	return &vuln
}

// checkSameSite 检查 Set-Cookie 中是否设置 SameSite 属性。
// 未设置 SameSite(默认 None)的会话 Cookie 在跨站请求中会被发送,增加 CSRF 风险。
func (p *CSRFDetectorPlugin) checkSameSite(ctx *scanner.ScanContext, resp *http.Response) *types.Vulnerability {
	if resp == nil {
		return nil
	}
	cookies := resp.Header["Set-Cookie"]
	if len(cookies) == 0 {
		return nil
	}
	risky := make([]string, 0)
	for _, c := range cookies {
		// 仅检查会话相关 Cookie。
		lower := strings.ToLower(c)
		if !strings.Contains(lower, "session") &&
			!strings.Contains(lower, "token") &&
			!strings.Contains(lower, "auth") &&
			!strings.Contains(lower, "sid") {
			continue
		}
		if strings.Contains(lower, "samesite=strict") ||
			strings.Contains(lower, "samesite=lax") {
			continue
		}
		// 提取 Cookie 名作为证据。
		name := c
		if eq := strings.Index(name, "="); eq > 0 {
			name = name[:eq]
		}
		risky = append(risky, name)
	}
	if len(risky) == 0 {
		return nil
	}
	evidence := fmt.Sprintf("会话 Cookie %v 未设置 SameSite 属性,默认在跨站请求中被发送,可被用于 CSRF 攻击", risky)
	vuln := newVuln(ctx, p.Name(),
		"会话 Cookie 未设置 SameSite 属性",
		"目标会话 Cookie 未设置 SameSite=Strict/Lax,在跨站请求中会被自动发送,使 CSRF 攻击更易成功。",
		evidence,
		"GET "+ctx.URL,
		strings.Join(cookies, "\n"),
		"为所有会话 Cookie 设置 SameSite=Lax 或 Strict;同时启用 CSRF token;HttpOnly 与 Secure 也建议开启。",
		types.SeverityLow)
	return &vuln
}
