// xss_stored.go 实现存储型 XSS 检测插件(简易版)。
//
// 检测原理: 向目标 URL(假定可作为提交入口)通过 POST 提交带唯一标记的
// XSS payload,随后通过 GET 访问原始 URL(假定可作为列表/详情页),
// 检查响应中是否持久化了该标记。若标记出现在 GET 响应且未被转义,
// 则判定为存储型 XSS。
//
// 由于真实存储型 XSS 涉及多步骤业务流(如表单提交→列表查看),本插件实现
// 一个基础版本: 假定 POST 到同一 URL 即可提交,GET 同一 URL 即可回看。
package plugins

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
	"shadowless/backend/utils"
)

// StoredXSSPlugin 是存储型 XSS 检测插件。
type StoredXSSPlugin struct{}

// storedXSSPayloads 是用于存储型 XSS 检测的 payload,占位 {m} 替换为唯一标记。
var storedXSSPayloads = []string{
	"<script>alert({m})</script>",
	"<img src=x onerror=alert({m})>",
	"<svg onload=alert({m})>",
	"<div data-x={m}>x</div>",
	"plain-marker-{m}",
}

// storedXSSFieldCandidates 是尝试作为提交字段的表单字段名。
var storedXSSFieldCandidates = []string{
	"name", "title", "content", "comment", "message", "body",
	"description", "text", "username", "nickname", "q", "search",
}

// init 注册存储型 XSS 插件。
func init() {
	Register(&StoredXSSPlugin{})
}

// Name 返回插件唯一名称。
func (p *StoredXSSPlugin) Name() string { return "xss-stored" }

// Description 返回插件的可读描述。
func (p *StoredXSSPlugin) Description() string {
	return "通过 POST 提交带唯一标记的 XSS payload,再 GET 访问同 URL 检查是否被持久化,以检测存储型 XSS 漏洞(简易版)。"
}

// Category 返回插件分类。
func (p *StoredXSSPlugin) Category() string { return "XSS" }

// Severity 返回默认严重等级。
func (p *StoredXSSPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *StoredXSSPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行存储型 XSS 检测。
func (p *StoredXSSPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}

	// 先 GET 一次基线响应,排除原本就含标记的情况。
	headers := map[string]string{
		"Accept":       "text/html,application/json;q=0.9",
		"Content-Type": "application/x-www-form-urlencoded",
	}
	_, baseBody, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	if err != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线 GET 失败: %v", err))
		return nil, nil
	}

	var vulns []types.Vulnerability
	seen := make(map[string]bool)

	for _, field := range storedXSSFieldCandidates {
		if ctx.IsCancelled() {
			break
		}
		for _, raw := range storedXSSPayloads {
			if ctx.IsCancelled() {
				break
			}
			marker := "xs" + utils.RandomString(10)
			payload := strings.ReplaceAll(raw, "{m}", marker)
			// 若基线响应已含该标记(理论不可能,因随机),跳过。
			if strings.Contains(baseBody, marker) {
				continue
			}
			body := url.Values{}
			body.Set(field, payload)
			reqBody := body.Encode()
			postHeaders := map[string]string{
				"Accept":       "text/html,application/json;q=0.9",
				"Content-Type": "application/x-www-form-urlencoded",
			}
			postResp, postRespBody, err := sendRequest(ctx, http.MethodPost, ctx.URL, reqBody, postHeaders)
			if err != nil {
				logDebug(ctx, p.Name(), fmt.Sprintf("POST 提交失败 field=%s: %v", field, err))
				continue
			}
			// 立即 GET 检查是否回显。
			getResp, getBody, err := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
			if err != nil {
				logDebug(ctx, p.Name(), fmt.Sprintf("回看 GET 失败: %v", err))
				continue
			}
			if !strings.Contains(getBody, marker) {
				continue
			}
			// 排除 POST 直接返回的回显(非存储)。
			if strings.Contains(postRespBody, marker) && !p.isStoredMarker(getBody, marker, payload) {
				continue
			}
			sig := fmt.Sprintf("%s|%s", field, raw)
			if seen[sig] {
				continue
			}
			seen[sig] = true
			evidence := fmt.Sprintf("字段 %q 提交 payload %q(POST 状态码 %d),随后 GET 响应(状态码 %d)中持久化了标记 %q",
				field, payload, postResp.StatusCode, getResp.StatusCode, marker)
			vulns = append(vulns, newVuln(ctx, p.Name(),
				"存储型 XSS (字段: "+field+")",
				"目标接受用户输入并持久化存储,后续页面访问时未转义输出,可在其他用户浏览器中执行任意 JavaScript,导致会话劫持与蠕虫式传播。",
				evidence,
				fmt.Sprintf("POST %s\n%s", ctx.URL, reqBody),
				truncateString(getBody, 500),
				"对所有持久化数据在输出时进行 HTML 上下文敏感编码;使用 CSP;启用 HttpOnly 与 SameSite Cookie 属性;对提交入口做输入校验。",
				types.SeverityHigh))
			break
		}
	}
	return vulns, nil
}

// isStoredMarker 进一步验证 GET 响应中确实包含 payload 关键片段,
// 排除标记只是巧合出现在响应中(如登录后用户名已被刷新)。
func (p *StoredXSSPlugin) isStoredMarker(getBody, marker, payload string) bool {
	idx := strings.Index(getBody, marker)
	if idx < 0 {
		return false
	}
	// 检查 marker 周围是否含 payload 的脚本特征。
	start := idx - 80
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + 80
	if end > len(getBody) {
		end = len(getBody)
	}
	snippet := strings.ToLower(getBody[start:end])
	for _, kw := range []string{"<script", "onerror", "onload", "<img", "<svg", "<iframe", "<body", "javascript:"} {
		if strings.Contains(snippet, kw) {
			return true
		}
	}
	return false
}
