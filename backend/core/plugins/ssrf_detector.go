// ssrf_detector.go 实现 SSRF (Server-Side Request Forgery) 检测插件。
//
// 检测原理: 在疑似 URL 类参数(如 url/callback/webhook/image/redirect 等)
// 中注入外部回连地址占位 (http://ssrf-test.example.com),通过观察响应内容、
// 状态码与延时,推断服务端是否发起对外请求。
//
// 由于无真实回连服务可用,本插件采用启发式判定:
//   1. 注入外部 URL 后响应中包含外部域名字符串或 DNS 解析错误信息;
//   2. 注入不可达 URL 后响应延迟显著高于基线;
//   3. 注入 http://127.0.0.1 等内网地址后,响应中包含本地服务特征。
package plugins

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
)

// SSRFDetectorPlugin 是 SSRF 检测插件。
type SSRFDetectorPlugin struct{}

// ssrfPayloads 是注入外部/内网 URL 的 payload 集合。
var ssrfPayloads = []string{
	"http://ssrf-test.example.com/",
	"http://ssrf-test.example.com:80/",
	"https://ssrf-test.example.com/",
	"//ssrf-test.example.com/",
	"http://127.0.0.1:80/",
	"http://127.0.0.1:8080/",
	"http://localhost/",
	"http://[::1]/",
	"http://169.254.169.254/latest/meta-data/", // AWS metadata
	"http://metadata.google.internal/computeMetadata/v1/",
	"dict://127.0.0.1:6379/INFO",
	"gopher://127.0.0.1:6379/_INFO",
	"file:///etc/passwd",
	"file:///c:/windows/win.ini",
}

// ssrfURLParamCandidates 是疑似 SSRF 入口的参数名,大小写不敏感。
var ssrfURLParamCandidates = []string{
	"url", "uri", "link", "src", "source", "img", "image", "imgurl",
	"callback", "webhook", "redirect", "redir", "next", "return",
	"target", "fetch", "load", "proxy", "remote", "endpoint",
	"page", "site", "host", "domain", "feed", "rss", "xml",
	"file", "path", "download", "fetch_url", "loadurl", "load_url",
	"ref", "to", "dest", "destination", "continue",
}

// ssrfIndicators 是响应中提示 SSRF 的特征字符串。
var ssrfIndicators = []string{
	// 域名解析失败
	"ssrf-test.example.com",
	"Name or service not known",
	"Could not resolve host",
	"getaddrinfo",
	"No address associated with hostname",
	"Temporary failure in name resolution",
	"DNS resolution failed",
	// 文件读取成功(SSRF file:// 协议)
	"root:x:0:0:",
	"[fonts]",
	"[extensions]",
	// AWS Metadata
	"ami-id",
	"instance-id",
	"security-credentials",
	// Google metadata
	"computeMetadata",
	// Redis INFO
	"redis_version",
	"redis_mode",
	// HTTP 错误
	"Connection refused",
	"curl error",
	"HTTP request failed",
}

// ssrfDelayThreshold 是判定延时 SSRF 的最小延时差。
const ssrfDelayThreshold = 2 * time.Second

// init 注册 SSRF 检测插件。
func init() {
	Register(&SSRFDetectorPlugin{})
}

// Name 返回插件唯一名称。
func (p *SSRFDetectorPlugin) Name() string { return "ssrf-detector" }

// Description 返回插件的可读描述。
func (p *SSRFDetectorPlugin) Description() string {
	return "向疑似 URL 类参数注入外部/内网地址占位,通过响应内容与延时特征检测 SSRF 漏洞。"
}

// Category 返回插件分类。
func (p *SSRFDetectorPlugin) Category() string { return "SSRF" }

// Severity 返回默认严重等级。
func (p *SSRFDetectorPlugin) Severity() types.Severity { return types.SeverityHigh }

// SupportedServices 返回支持的服务列表。
func (p *SSRFDetectorPlugin) SupportedServices() []string { return []string{"http", "https"} }

// Check 对当前目标执行 SSRF 检测。
func (p *SSRFDetectorPlugin) Check(ctx *scanner.ScanContext) ([]types.Vulnerability, error) {
	if !supportsHTTP(ctx) {
		return nil, nil
	}
	params := queryParamValues(ctx.URL)
	if len(params) == 0 {
		return nil, nil
	}

	targets := p.findSSRFParams(params)
	if len(targets) == 0 {
		// 若未识别出 URL 参数,则对所有参数测试前若干条 payload。
		for k := range params {
			targets = append(targets, k)
		}
	}
	if len(targets) > 5 {
		targets = targets[:5]
	}
	logDebug(ctx, p.Name(), fmt.Sprintf("识别到 %d 个候选 SSRF 参数", len(targets)))

	headers := map[string]string{"Accept": "text/html,application/json;q=0.9"}
	// 基线延时。
	_, _, baselineErr := sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	baselineStart := time.Now()
	_, _, _ = sendRequest(ctx, http.MethodGet, ctx.URL, "", headers)
	baselineDur := time.Since(baselineStart)
	if baselineErr != nil {
		logDebug(ctx, p.Name(), fmt.Sprintf("基线请求失败: %v", baselineErr))
	}

	var vulns []types.Vulnerability
	seen := make(map[string]bool)

	for _, key := range targets {
		if ctx.IsCancelled() {
			break
		}
		for _, payload := range ssrfPayloads {
			if ctx.IsCancelled() {
				break
			}
			injected := withQueryParam(ctx.URL, key, payload)
			start := time.Now()
			resp, body, err := sendRequest(ctx, http.MethodGet, injected, "", headers)
			elapsed := time.Since(start)
			if err != nil {
				logDebug(ctx, p.Name(), fmt.Sprintf("请求失败 %s=%s: %v", key, payload, err))
				continue
			}
			// 判定 1: 响应包含 SSRF 指示符。
			hit := containsAnyFold(body, ssrfIndicators)
			// 判定 2: 显著延时(可能服务端在等待不可达主机超时)。
			delayed := elapsed-baselineDur >= ssrfDelayThreshold && elapsed >= ssrfDelayThreshold
			if !hit && !delayed {
				continue
			}
			sig := fmt.Sprintf("%s|%s|%v", key, payload, hit)
			if seen[sig] {
				continue
			}
			seen[sig] = true
			indicator := "响应包含 SSRF 指示符"
			if !hit {
				indicator = fmt.Sprintf("响应延时 %v(基线 %v),疑似服务端发起对外请求", elapsed, baselineDur)
			}
			evidence := fmt.Sprintf("参数 %q 注入 %q 后,状态码 %d,%s",
				key, payload, resp.StatusCode, indicator)
			vulns = append(vulns, newVuln(ctx, p.Name(),
				"SSRF 服务端请求伪造 (参数: "+key+")",
				"目标服务端在处理用户提供的 URL 参数时发起了对外部/内网地址的请求,可被利用以扫描内网、读取云元数据或攻击内部服务。",
				evidence,
				"GET "+injected,
				truncateString(body, 500),
				"严禁直接使用用户输入作为 URL;对 URL 进行白名单校验;禁用 file://、gopher://、dict:// 等危险协议;限制可访问的 IP 段(禁止内网与元数据地址)。",
				types.SeverityHigh))
			break
		}
	}
	return vulns, nil
}

// findSSRFParams 从查询参数中识别疑似 SSRF 入口的参数名。
func (p *SSRFDetectorPlugin) findSSRFParams(params map[string][]string) []string {
	var out []string
	for k := range params {
		lower := strings.ToLower(k)
		for _, c := range ssrfURLParamCandidates {
			if lower == c || strings.Contains(lower, c) {
				out = append(out, k)
				break
			}
		}
	}
	return out
}
