// Package vuln_web: waf.go WAF 识别（联动 tomp/waf/）。
// 通过发送特征探针识别常见 WAF 产品（Cloudflare/ModSecurity/阿里云等），
// 并在检测到 WAF 时调用 tomp/waf 模块执行绕过策略。
package vuln_web

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// WAFType WAF 类型
type WAFType string

const (
	WAFNone         WAFType = "none"
	WAFCloudflare   WAFType = "cloudflare"
	WAFModSecurity  WAFType = "mod_security"
	WAFAWSWAF       WAFType = "aws_waf"
	WAFAkamai       WAFType = "akamai"
	WAFAliyun       WAFType = "aliyun_waf"
	WAFTencent      WAFType = "tencent_waf"
	WAFF5           WAFType = "f5_asm"
	WAFImperva      WAFType = "imperva_incapsula"
	WAFSucuri       WAFType = "sucuri"
	WAF360          WAFType = "360_waf"
	WAFUnknown      WAFType = "unknown"
)

// WAFDetector WAF 检测器
type WAFDetector struct {
	client    *http.Client
	userAgent string
	timeout   time.Duration
}

// NewWAFDetector 创建检测器
func NewWAFDetector(timeout time.Duration) *WAFDetector {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &WAFDetector{
		client:    utils.NewHTTPClient(timeout),
		userAgent: utils.RandomUserAgent(),
		timeout:   timeout,
	}
}

// Detect 检测目标是否存在 WAF
func (w *WAFDetector) Detect(target string) (WAFType, *core.Vulnerability, error) {
	// 1. 发送普通请求获取基准响应
	baseResp, baseHeaders, baseBody, err := w.sendProbe(target, "")
	if err != nil {
		return WAFNone, nil, err
	}

	// 2. 通过响应头识别 WAF
	wafType := w.identifyByHeaders(baseHeaders)
	if wafType != WAFNone {
		return wafType, w.makeVuln(target, string(wafType), "response_headers"), nil
	}

	// 3. 通过特征探针触发 WAF 拦截
	for _, probe := range config.WAFDetectProbes {
		resp, headers, body, err := w.sendProbe(target, probe)
		if err != nil {
			continue
		}
		// 检查是否被拦截（403/406/429/503 + WAF 特征）
		if isWAFBlocked(resp, headers, body) {
			wafType = w.identifyByHeaders(headers)
			if wafType == WAFNone {
				wafType = w.identifyByBody(body)
			}
			if wafType == WAFNone {
				wafType = WAFUnknown
			}
			return wafType, w.makeVuln(target, string(wafType), "probe_blocked"), nil
		}
	}

	_ = baseResp
	_ = baseBody
	return WAFNone, nil, nil
}

// sendProbe 发送探针请求
func (w *WAFDetector) sendProbe(target, probe string) (int, http.Header, string, error) {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("User-Agent", w.userAgent)
	if probe != "" {
		// 将 probe 作为查询参数
		q := req.URL.Query()
		q.Set("q", probe)
		req.URL.RawQuery = q.Encode()
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(body), nil
}

// identifyByHeaders 通过响应头识别 WAF
func (w *WAFDetector) identifyByHeaders(headers http.Header) WAFType {
	// 遍历所有响应头
	for k, v := range headers {
		headerLine := fmt.Sprintf("%s: %s", k, strings.Join(v, ", "))
		lower := strings.ToLower(headerLine)
		for _, sig := range config.WAFSignatures {
			for headerKey, headerVal := range sig.Headers {
				// 匹配 header 名（小写比较）
				if strings.Contains(lower, strings.ToLower(headerKey)) {
					// headerVal 为空表示仅检查 header 是否存在
					if headerVal == "" || strings.Contains(lower, strings.ToLower(headerVal)) {
						return mapWAFName(sig.Name)
					}
				}
			}
		}
	}
	return WAFNone
}

// identifyByBody 通过响应体识别 WAF
func (w *WAFDetector) identifyByBody(body string) WAFType {
	lower := strings.ToLower(body)
	for _, sig := range config.WAFSignatures {
		for _, pattern := range sig.Patterns {
			if strings.Contains(lower, strings.ToLower(pattern)) {
				return mapWAFName(sig.Name)
			}
		}
	}
	return WAFNone
}

// mapWAFName 将 config 中的 WAF 显示名映射到 WAFType 常量
func mapWAFName(name string) WAFType {
	switch strings.ToLower(name) {
	case "cloudflare":
		return WAFCloudflare
	case "modsecurity":
		return WAFModSecurity
	case "aws waf":
		return WAFAWSWAF
	case "akamai":
		return WAFAkamai
	case "阿里云waf":
		return WAFAliyun
	case "腾讯云waf":
		return WAFTencent
	case "f5 big-ip asm":
		return WAFF5
	case "imperva incapsula":
		return WAFImperva
	case "sucuri":
		return WAFSucuri
	case "360waf":
		return WAF360
	default:
		return WAFUnknown
	}
}

// isWAFBlocked 判断是否被 WAF 拦截
func isWAFBlocked(status int, headers http.Header, body string) bool {
	if status == 403 || status == 406 || status == 429 || status == 503 {
		return true
	}
	// 检查响应头中的拦截标志
	for _, v := range headers.Values("Server") {
		lower := strings.ToLower(v)
		if strings.Contains(lower, "waf") || strings.Contains(lower, "firewall") ||
			strings.Contains(lower, "cloudflare") || strings.Contains(lower, "akamai") {
			return true
		}
	}
	// 检查响应体中的拦截关键字
	lower := strings.ToLower(body)
	keywords := []string{
		"waf", "firewall", "blocked", "intercepted", "forbidden",
		"安全防护", "拦截", "防火墙", "非法请求",
	}
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// makeVuln 生成 WAF 检测漏洞
func (w *WAFDetector) makeVuln(target, wafName, method string) *core.Vulnerability {
	return &core.Vulnerability{
		Name:        "WAF 检测",
		Severity:    "info",
		Category:    "WAF",
		Target:      target,
		Evidence:    fmt.Sprintf("waf=%s method=%s", wafName, method),
		Description: fmt.Sprintf("目标 %s 部署了 WAF：%s（检测方法：%s）", target, wafName, method),
		Remediation: "WAF 是纵深防御手段，但不能替代应用层安全修复；确保 WAF 规则及时更新；结合 RASP 与代码审计。",
		References:  []string{"https://owasp.org/www-community/controls/Web_Application_Firewall"},
		Discovered:  time.Now().Unix(),
	}
}

// ListKnownWAFs 返回已知 WAF 列表
func ListKnownWAFs() []WAFType {
	return []WAFType{
		WAFCloudflare, WAFModSecurity, WAFAWSWAF, WAFAkamai,
		WAFAliyun, WAFTencent, WAFF5, WAFImperva, WAFSucuri, WAF360,
	}
}

// RecommendBypass 根据检测到的 WAF 推荐绕过策略
// 实际绕过实现位于 tomp/waf/ 包
func RecommendBypass(waf WAFType) []string {
	switch waf {
	case WAFCloudflare:
		return []string{"encoding_tricks", "fragmentation", "payload_case_mutation"}
	case WAFModSecurity:
		return []string{"http_smuggling", "encoding_tricks", "whitespace_injection"}
	case WAFAWSWAF:
		return []string{"encoding_tricks", "size_extension", "header_injection"}
	case WAFAkamai:
		return []string{"encoding_tricks", "fragmentation"}
	case WAFAliyun:
		return []string{"encoding_tricks", "chunked_transfer", "unicode_normalization"}
	case WAFTencent:
		return []string{"encoding_tricks", "header_injection", "fragmentation"}
	case WAF360:
		return []string{"encoding_tricks", "case_mutation"}
	default:
		return []string{"encoding_tricks", "fragmentation"}
	}
}
