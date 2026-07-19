// helpers.go 提供 plugins 包内各具体漏洞检测插件共享的辅助函数,
// 包括 HTTP 请求发送、响应读取、URL 查询参数操作、漏洞记录构造等。
//
// 本文件不实现任何具体漏洞检测逻辑,仅作为各插件的公共基础设施,
// 避免每个插件重复实现 HTTP 客户端封装、URL 解析与日志输出样板代码。
package plugins

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"shadowless/backend/core/payloads"
	"shadowless/backend/core/scanner"
	"shadowless/backend/types"
	"shadowless/backend/utils"
)

// 日志模块名前缀,所有插件统一使用 "plugins." 前缀以便在前端过滤展示。
const modulePrefix = "plugins."

// defaultTimeout 是 ScanContext.Timeout 为 0 时使用的兜底超时。
const defaultTimeout = 30 * time.Second

// maxBodyBytes 限制单次响应读取的最大字节数,防止内存爆炸。
const maxBodyBytes = 2 * 1024 * 1024

// sharedGenerator 是包级共享的 Payload 生成器,各插件通过 getGenerator 复用。
var sharedGenerator = payloads.NewGenerator()

// getGenerator 返回共享 Payload 生成器,若未加载则尝试加载。
// 加载失败时返回未加载的 Generator,调用方需自行处理 GetPayloads 返回 nil 的情况。
func getGenerator() *payloads.Generator {
	if !sharedGenerator.IsLoaded() {
		_ = sharedGenerator.LoadFromEmbed()
	}
	return sharedGenerator
}

// sendRequest 发送一次 HTTP 请求并读取响应体为字符串。
// body 为空字符串时表示无请求体;headers 可为 nil。
// 返回的响应对象已读完 body 且已关闭,调用方无需再次关闭。
// ctx 或 ctx.HTTPClient 为 nil 时返回错误。
// 网络错误统一返回 error,调用方应处理而非 panic。
func sendRequest(ctx *scanner.ScanContext, method, rawURL, body string, headers map[string]string) (*http.Response, string, error) {
	if ctx == nil || ctx.HTTPClient == nil {
		return nil, "", errors.New("scan context or HTTP client is nil")
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	reqCtx := ctx.Ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return nil, "", err
	}
	if headers != nil {
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", utils.RandomUserAgent())
	}
	resp, err := ctx.HTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return resp, "", err
	}
	return resp, string(data), nil
}

// sendRequestNoRedirect 与 sendRequest 行为相同,但不跟随 3xx 重定向。
// 用于开放重定向等需要直接观察 Location 响应头的检测场景。
// 通过浅拷贝 ctx.HTTPClient 并设置 CheckRedirect 实现,Transport/Timeout 等保持共享。
func sendRequestNoRedirect(ctx *scanner.ScanContext, method, rawURL, body string, headers map[string]string) (*http.Response, string, error) {
	if ctx == nil || ctx.HTTPClient == nil {
		return nil, "", errors.New("scan context or HTTP client is nil")
	}
	client := *ctx.HTTPClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	savedClient := ctx.HTTPClient
	ctx.HTTPClient = &client
	defer func() { ctx.HTTPClient = savedClient }()
	return sendRequest(ctx, method, rawURL, body, headers)
}

// newVuln 构造一条 Vulnerability 记录,自动填充 ID、ScanID、Target、DiscoveredAt。
// Target 优先使用 ctx.URL,无 URL 时回退到 ctx.Target。
func newVuln(ctx *scanner.ScanContext, pluginName, title, description, evidence, request, response, remediation string, severity types.Severity) types.Vulnerability {
	target := ""
	if ctx != nil {
		target = ctx.URL
		if target == "" {
			target = ctx.Target
		}
	}
	return types.Vulnerability{
		ID:           utils.RandomString(12),
		ScanID:        ctx.ScanID,
		Target:        target,
		PluginName:   pluginName,
		Severity:      string(severity),
		Title:        title,
		Description:  description,
		Evidence:     evidence,
		Request:      request,
		Response:     response,
		Remediation:  remediation,
		DiscoveredAt: time.Now(),
	}
}

// queryParamValues 返回 rawURL 的查询参数映射(url.Values)。
// 解析失败返回 nil。结果可被调用方安全修改。
func queryParamValues(rawURL string) url.Values {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return u.Query()
}

// withQueryParam 返回将 rawURL 中指定查询参数替换为 value 后的完整 URL。
// 若 key 不存在则追加。解析失败时原样返回 rawURL。
func withQueryParam(rawURL, key, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// containsAnyFold 大小写不敏感地判断 s 是否包含 subs 中任一子串。
// subs 为空时返回 false;subs 中空字符串会被忽略。
func containsAnyFold(s string, subs []string) bool {
	if len(subs) == 0 {
		return false
	}
	lower := strings.ToLower(s)
	for _, sub := range subs {
		if sub != "" && strings.Contains(lower, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// indexOfAnyFold 返回 subs 中任一子串在 s 中首次出现的最小起始下标,
// 大小写不敏感。所有子串均未匹配时返回 -1。
func indexOfAnyFold(s string, subs []string) int {
	lower := strings.ToLower(s)
	first := -1
	for _, sub := range subs {
		if sub == "" {
			continue
		}
		idx := strings.Index(lower, strings.ToLower(sub))
		if idx >= 0 && (first == -1 || idx < first) {
			first = idx
		}
	}
	return first
}

// truncateString 截断字符串到最大长度,超出部分以 "..." 标记。
// max <= 0 或字符串长度不超过 max 时原样返回。
func truncateString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max < 4 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

// supportsHTTP 判断 ScanContext 是否支持 HTTP/HTTPS 检测。
// 要求 ctx、ctx.HTTPClient、ctx.URL 均非空,且 Service 为 http/https。
func supportsHTTP(ctx *scanner.ScanContext) bool {
	if ctx == nil || ctx.HTTPClient == nil || ctx.URL == "" {
		return false
	}
	return ctx.Service == "http" || ctx.Service == "https"
}

// isRedirectParam 判断参数名是否疑似重定向参数(如 url/redirect/next/return)。
// 大小写不敏感。
func isRedirectParam(name string) bool {
	lower := strings.ToLower(name)
	candidates := []string{
		"url", "redirect", "redir", "next", "return", "returnurl", "returnto",
		"goto", "dest", "destination", "continue", "target", "to", "from", "ref",
		"callback", "redirect_url", "redirecturl",
	}
	for _, c := range candidates {
		if lower == c {
			return true
		}
	}
	return false
}

// logDebug 在 ctx.Logger 非 nil 时记录 DEBUG 级别日志。
// module 自动加上 "plugins." 前缀。
func logDebug(ctx *scanner.ScanContext, module, message string) {
	if ctx == nil || ctx.Logger == nil {
		return
	}
	ctx.Logger.Debug(modulePrefix+module, message)
}

// logInfo 在 ctx.Logger 非 nil 时记录 INFO 级别日志。
func logInfo(ctx *scanner.ScanContext, module, message string) {
	if ctx == nil || ctx.Logger == nil {
		return
	}
	ctx.Logger.Info(modulePrefix+module, message)
}

// logWarn 在 ctx.Logger 非 nil 时记录 WARN 级别日志。
func logWarn(ctx *scanner.ScanContext, module, message string) {
	if ctx == nil || ctx.Logger == nil {
		return
	}
	ctx.Logger.Warn(modulePrefix+module, message)
}

// headerValue 大小写不敏感地获取响应头中指定 key 的值。
// 不存在时返回空字符串。多个值时返回第一个。
func headerValue(resp *http.Response, key string) string {
	if resp == nil {
		return ""
	}
	for k, vs := range resp.Header {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}
