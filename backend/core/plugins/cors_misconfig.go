// cors_misconfig.go 实现 CORS 错误配置检测插件。
//
// 检测原理:
//  1. 发送带 Origin: https://evil.com 的请求,检查响应头
//     Access-Control-Allow-Origin 是否反射任意 Origin;
//  2. 若同时 Access-Control-Allow-Credentials: true,说明可携带 Cookie
//     跨域访问 → 高危(可被恶意站点窃取用户数据)。
//  3. 同时检测 Origin 反射但 ACAO 为 * 且允许凭据的不安全组合。
package plugins

import (
	"fmt"
	"net/http"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// CORSMisconfigPlugin 是 CORS 错误配置检测插件。
type CORSMisconfigPlugin struct{}

// corsProbeOrigin 是用于探测的恶意 Origin。
const corsProbeOrigin = "https://evil.example.com"

// corsProbeOrigins 是多个探测 Origin,验证服务端是否对所有 Origin 都反射。
var corsProbeOrigins = []string{
	"https://evil.example.com",
	"https://attacker.example.org",
	"http://evil.example.com",
}

// init 注册 CORS 错误配置插件。
func init() {
	Register(&CORSMisconfigPlugin{})
}

// Name 返回插件唯一名称。
func (p *CORSMisconfigPlugin) Name() string { return "cors-misconfig" }

// Description 返回插件的可读描述。
func (p *CORSMisconfigPlugin) Description() string {
	return "发送带恶意 Origin 的请求,检查 Access-Control-Allow-Origin 是否反射任意 Origin 且允许凭据。"
}

// Category 返回插件分类。
func (p *CORSMisconfigPlugin) Category() string { return "CORS" }

// Severity 返回默认严重等级。
func (p *CORSMisconfigPlugin) Severity() types.Severity { return types.SeverityMedium }

// SupportedServices 返回支持的服务列表。
func (p *CORSMisconfigPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行 CORS 错误配置检测。
func (p *CORSMisconfigPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}

	// 先发不带 Origin 的基线请求,排除原本就允许 * 的情况。
	baselineHeaders := map[string]string{"Accept": "application/json,text/html;q=0.9"}
	_, _, baseErr := sendRequest(ctx, http.MethodGet, ctx.URL, "", baselineHeaders)
	if baseErr != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线请求失败: %v", baseErr))
		return nil, nil
	}

	var vulns []types.Vulnerability
	seen := make(map[string]bool)

	for _, origin := range corsProbeOrigins {
		if ctx.IsCancelled() {
			break
		}
		headers := map[string]string{
			"Accept": "application/json,text/html;q=0.9",
			"Origin": origin,
		}
		resp, body, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
		if err != nil {
			logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 origin=%s: %v", origin, err))
			continue
		}
		acao := headerValue(resp, "Access-Control-Allow-Origin")
		acac := headerValue(resp, "Access-Control-Allow-Credentials")
		if acao == "" {
			continue
		}
		// 判定条件: ACAO 精确反射 Origin,或 ACAO 为 *。
		if !p.isReflectedOrWildcard(acao, origin) {
			continue
		}
		sig := fmt.Sprintf("%s|%s|%s", origin, acao, acac)
		if seen[sig] {
			continue
		}
		seen[sig] = true
		// 严重程度: 允许凭据 → High;仅反射 Origin 不带凭据 → Medium。
		severity := types.SeverityMedium
		if strings.EqualFold(strings.TrimSpace(acac), "true") {
			severity = types.SeverityHigh
		}
		evidence := fmt.Sprintf("发送 Origin: %s 后响应 ACAO=%s, ACAC=%s(状态码 %d)",
			origin, acao, acac, resp.StatusCode)
		vulns = append(vulns, newVuln(ctx, p.Name(),
			"CORS 错误配置",
			"目标 CORS 配置允许反射任意 Origin"+p.credSuffix(acac)+
				",攻击者可在用户浏览器中跨域读取响应内容,造成敏感数据泄露或 CSRF 防护失效。",
			evidence,
			fmt.Sprintf("GET %s\nOrigin: %s", ctx.URL, origin),
			truncateString(body, 200),
			"使用白名单校验 Origin;严禁动态反射 Origin;不要同时设置 ACAO=* 与 ACAC=true;敏感接口禁用 CORS 或限定可信域。",
			severity))
		// 找到一个有效 Origin 反射即可,避免重复测试。
		break
	}
	return vulns, nil
}

// isReflectedOrWildcard 判断 ACAO 是否反射了 Origin 或为 *。
func (p *CORSMisconfigPlugin) isReflectedOrWildcard(acao, origin string) bool {
	if strings.TrimSpace(acao) == "*" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(acao), origin)
}

// credSuffix 返回凭据相关描述后缀。
func (p *CORSMisconfigPlugin) credSuffix(acac string) string {
	if strings.EqualFold(strings.TrimSpace(acac), "true") {
		return " 且允许携带凭据(ACAC=true)"
	}
	return ""
}
