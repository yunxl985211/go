// Package waf_bypass 实现无影扫描器的 WAF 检测与绕过模块。
//
// 本包提供以下能力:
//   - WAFDetector: 通过发送多种探针请求,基于内嵌 WAF 签名库识别目标站点前置 WAF
//   - Evasion 接口与多种实现: 大小写变换、关键字替换、HPP、分块传输、协议混淆等
//   - EncoderEvasion: 多种编码绕过(base64/url/hex/html_entity/unicode_escape/double_encode)
//   - Fragmentor: payload 与 HTTP 请求分片
//   - ProtocolConfusion: HTTP/0.9、流水线、畸形 Header、Transfer-Encoding 操控
//   - Pipeline: 基于 DSL 的规避流水线执行器,串联多个 Evasion 步骤
//
// 所有方法对网络错误零 panic,失败时返回错误,调用方应处理而非崩溃。
package waf_bypass

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"shadowless/backend/embed"
	"shadowless/backend/logger"
	"shadowless/backend/network"
	"shadowless/backend/types"
	"shadowless/backend/utils"
)

// 默认 WAF 检测相关常量。
const (
	// wafDetectTimeout 单次探针请求超时时间。
	wafDetectTimeout = 8 * time.Second
	// wafMaxBodyBytes 限制单次响应读取的最大字节数,用于签名匹配。
	wafMaxBodyBytes = 64 * 1024
	// wafMinConfidence 是判定为已识别 WAF 的最低置信度阈值。
	wafMinConfidence = 0.3
)

// compiledWafSignature 是预编译过的 WAF 签名,避免每次匹配都重新编译正则。
type compiledWafSignature struct {
	// original 原始签名定义。
	original embed.WafSignature
	// headerRegex 编译后的响应头匹配规则,key 为小写 header 名。
	headerRegex map[string]*regexp.Regexp
	// bodyRegex 编译后的响应体匹配正则,空模式时为 nil。
	bodyRegex *regexp.Regexp
	// cookieRegex 编译后的 Cookie 匹配正则,空模式时为 nil。
	cookieRegex *regexp.Regexp
}

// wafProbe 描述单个探针请求,用于触发 WAF 不同行为。
type wafProbe struct {
	// name 探针名称,用于日志。
	name string
	// path 请求路径,空表示 "/"。
	path string
	// query 追加到 URL 的查询串,空表示无。
	query string
}

// wafProbeResponse 描述一次探针响应的标准化摘要,用于签名匹配。
type wafProbeResponse struct {
	// statusCode HTTP 状态码,0 表示无响应。
	statusCode int
	// headers 小写 header 名 -> 值(多个值以 ", " 拼接)。
	headers map[string]string
	// cookies 所有 Set-Cookie 值拼接成的字符串,用于正则匹配。
	cookies string
	// body 响应体字符串(已限制大小)。
	body string
}

// WAFDetector 是无影扫描器的 WAF 指纹识别器,通过发送多个探针请求,
// 基于内嵌 WAF 签名库(embed.WafSignature)匹配响应头/响应体/Cookie/状态码,
// 返回置信度最高的 WAF 信息。
//
// WAFDetector 在构造时一次性加载并编译所有签名正则,后续检测调用均为只读、
// 可并发安全调用。
type WAFDetector struct {
	// signatures 已编译的 WAF 签名列表(只读)。
	signatures []compiledWafSignature
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// dialer 共享拨号器,用于发起 HTTP 探针;为 nil 时使用标准 net.Dialer。
	dialer *network.Dialer
	// httpClient 用于发送探针请求的客户端。
	httpClient *http.Client
	// probes 内置探针列表,在构造时初始化。
	probes []wafProbe
}

// NewWAFDetector 创建一个新的 WAFDetector。
// 自动从 embed.Resources 加载 WAF 签名并编译正则;签名加载失败时使用空列表,
// Detect 将始终返回 "未检测到 WAF" 的零结果,不报错。
// log 为 nil 时使用 logger.Default();dialer 可为 nil,此时使用标准 HTTP 客户端。
func NewWAFDetector(dialer *network.Dialer, log *logger.Hub) *WAFDetector {
	if log == nil {
		log = logger.Default()
	}
	d := &WAFDetector{
		logger: log,
		dialer: dialer,
		probes: defaultWafProbes(),
	}
	rawSigs := embed.Resources.WafSignatures()
	if len(rawSigs) == 0 {
		log.Warn("waf_bypass.detector", "no WAF signatures loaded, detection will always return no-WAF")
	}
	d.signatures = make([]compiledWafSignature, 0, len(rawSigs))
	for _, sig := range rawSigs {
		cs := compiledWafSignature{original: sig, headerRegex: make(map[string]*regexp.Regexp)}
		for hk, hv := range sig.Headers {
			if hv == "" {
				// 空模式: 仅检查头是否存在,用哨兵正则匹配任意非空。
				cs.headerRegex[hk] = regexp.MustCompile(`(?is).`)
				continue
			}
			re, err := regexp.Compile(hv)
			if err != nil {
				log.Debug("waf_bypass.detector",
					fmt.Sprintf("WAF %q header %q regex compile failed: %v", sig.Name, hk, err))
				continue
			}
			cs.headerRegex[hk] = re
		}
		if sig.BodyRegex != "" {
			if re, err := regexp.Compile(sig.BodyRegex); err == nil {
				cs.bodyRegex = re
			} else {
				log.Debug("waf_bypass.detector",
					fmt.Sprintf("WAF %q body regex compile failed: %v", sig.Name, err))
			}
		}
		if sig.Cookie != "" {
			if re, err := regexp.Compile(sig.Cookie); err == nil {
				cs.cookieRegex = re
			} else {
				log.Debug("waf_bypass.detector",
					fmt.Sprintf("WAF %q cookie regex compile failed: %v", sig.Name, err))
			}
		}
		d.signatures = append(d.signatures, cs)
	}
	if dialer != nil {
		base := dialer.HTTPClient()
		bc := *base
		bc.Timeout = wafDetectTimeout
		// 不跟随重定向,以便观察 WAF 拦截页本身的状态码与响应。
		bc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
		d.httpClient = &bc
	} else {
		d.httpClient = &http.Client{
			Timeout: wafDetectTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return d
}

// defaultWafProbes 返回内置的 WAF 探针列表,覆盖普通请求与三类恶意 payload。
func defaultWafProbes() []wafProbe {
	return []wafProbe{
		{
			name: "normal",
			path: "/",
		},
		{
			name: "sqli",
			path: "/",
			// 经典 SQL 注入 payload,触发基于规则的 WAF 拦截页面。
			query: "id=1' OR '1'='1",
		},
		{
			name: "xss",
			path: "/",
			// 经典 XSS payload,触发基于脚本关键字过滤的 WAF。
			query: "q=<script>alert(1)</script>",
		},
		{
			name: "lfi",
			path: "/",
			// 路径穿越 payload,触发基于文件路径规则的 WAF。
			query: "file=../../../etc/passwd",
		},
	}
}

// Detect 对 target 发送多个探针请求,匹配 WAF 签名库,返回置信度最高的 WafInfo。
// target 应为完整 URL(形如 http://example.com 或 https://example.com:8443);
// 若未指定 scheme,默认使用 http。
// 未匹配到任何 WAF 时返回零值 WafInfo 与 nil error。
// 网络错误统一返回 error,调用方应处理而非 panic。
func (d *WAFDetector) Detect(target string) (types.WafInfo, error) {
	if d == nil {
		return types.WafInfo{}, fmt.Errorf("waf_bypass: detector is nil")
	}
	if strings.TrimSpace(target) == "" {
		return types.WafInfo{}, fmt.Errorf("waf_bypass: target is empty")
	}
	normalized, err := normalizeTargetURL(target)
	if err != nil {
		return types.WafInfo{}, fmt.Errorf("waf_bypass: normalize target: %w", err)
	}

	// candidate -> 累计分数。每个探针命中增加 0.25 ~ 1.0 分(视命中维度)。
	type candidate struct {
		name      string
		score     float64
		hits      int
		signature string
	}
	scores := make(map[string]*candidate)

	for _, probe := range d.probes {
		resp, err := d.sendProbe(normalized, probe)
		if err != nil {
			// 网络错误记日志但不中断,继续下一个探针以提高鲁棒性。
			d.logger.Debug("waf_bypass.detector",
				fmt.Sprintf("probe %q on %s failed: %v", probe.name, target, err))
			continue
		}
		for i := range d.signatures {
			cs := &d.signatures[i]
			matched, dim := d.matchSignature(resp, cs)
			if !matched {
				continue
			}
			// 每个命中维度 0.25 分,4 个维度满分 1.0;status_code 单独命中给较低分。
			delta := 0.25 * float64(dim)
			if delta > 1.0 {
				delta = 1.0
			}
			c, ok := scores[cs.original.Name]
			if !ok {
				c = &candidate{name: cs.original.Name, signature: describeSignature(cs)}
				scores[cs.original.Name] = c
			}
			c.score += delta
			c.hits++
		}
	}

	if len(scores) == 0 {
		d.logger.Info("waf_bypass.detector", fmt.Sprintf("no WAF detected for target %s", target))
		return types.WafInfo{}, nil
	}

	// 选取得分最高的候选,归一化为 0-1.0 的置信度(上限 1.0)。
	var best *candidate
	for _, c := range scores {
		if best == nil || c.score > best.score {
			best = c
		}
	}
	confidence := best.score
	if confidence > 1.0 {
		confidence = 1.0
	}
	if confidence < wafMinConfidence {
		d.logger.Debug("waf_bypass.detector",
			fmt.Sprintf("candidate WAF %s confidence %.2f below threshold, ignoring", best.name, confidence))
		return types.WafInfo{}, nil
	}
	info := types.WafInfo{
		Name:       best.name,
		Confidence: confidence,
		Type:       classifyWaf(best.name),
		Signature:  best.signature,
	}
	d.logger.Info("waf_bypass.detector",
		fmt.Sprintf("detected WAF %s (confidence=%.2f, type=%s) for target %s",
			info.Name, info.Confidence, info.Type, target))
	return info, nil
}

// sendProbe 发送单个探针请求并返回标准化响应摘要。
func (d *WAFDetector) sendProbe(base string, probe wafProbe) (*wafProbeResponse, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}
	if probe.path != "" {
		u.Path = probe.path
	}
	if probe.query != "" {
		// 直接拼接原始查询串,保留恶意字符以便触发 WAF。
		if u.RawQuery == "" {
			u.RawQuery = probe.query
		} else {
			u.RawQuery = u.RawQuery + "&" + probe.query
		}
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), wafDetectTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build probe request: %w", err)
	}
	req.Header.Set("User-Agent", utils.RandomUserAgent())
	req.Header.Set("Accept", "*/*")
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send probe: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, wafMaxBodyBytes))
	out := &wafProbeResponse{
		statusCode: resp.StatusCode,
		headers:    make(map[string]string),
		body:       string(body),
	}
	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		out.headers[lk] = strings.Join(vs, ", ")
	}
	// 合并所有 Set-Cookie 值用于 Cookie 正则匹配。
	if cookies, ok := out.headers["set-cookie"]; ok {
		out.cookies = cookies
	}
	return out, nil
}

// matchSignature 检查响应是否命中给定签名,返回是否命中与命中维度数。
// 命中维度数: header + body + cookie + status_code,每个命中维度 +1。
// status_code=0 视为通配(始终命中该维度)。
func (d *WAFDetector) matchSignature(resp *wafProbeResponse, cs *compiledWafSignature) (bool, int) {
	if resp == nil {
		return false, 0
	}
	// status_code 维度: 签名为 0 时通配,否则需精确匹配。
	statusHit := cs.original.StatusCode == 0 || resp.statusCode == cs.original.StatusCode

	// header 维度: 所有 header 规则需同时命中(规则为空时不计 header 维度)。
	headerHit := true
	headerRules := 0
	for hk, re := range cs.headerRegex {
		headerRules++
		v, ok := resp.headers[hk]
		if !ok || v == "" {
			headerHit = false
			break
		}
		if !re.MatchString(v) {
			headerHit = false
			break
		}
	}

	// body 维度: 仅在签名定义了 body_regex 时检查。
	bodyHit := true
	hasBodyRule := cs.bodyRegex != nil
	if hasBodyRule {
		bodyHit = cs.bodyRegex.MatchString(resp.body)
	}

	// cookie 维度: 仅在签名定义了 cookie 时检查。
	cookieHit := true
	hasCookieRule := cs.cookieRegex != nil
	if hasCookieRule {
		cookieHit = cs.cookieRegex.MatchString(resp.cookies)
	}

	// 至少一个非通配维度命中才算整体命中。
	anyConcrete := headerHit && headerRules > 0
	if hasBodyRule && bodyHit {
		anyConcrete = true
	}
	if hasCookieRule && cookieHit {
		anyConcrete = true
	}
	if cs.original.StatusCode != 0 && statusHit {
		anyConcrete = true
	}
	if !anyConcrete {
		return false, 0
	}

	// 计入维度数: header + body + cookie + status(通配的 status 仍计为命中维度)。
	dim := 0
	if headerHit && headerRules > 0 {
		dim++
	}
	if hasBodyRule && bodyHit {
		dim++
	}
	if hasCookieRule && cookieHit {
		dim++
	}
	if statusHit {
		dim++
	}
	return true, dim
}

// describeSignature 生成签名的可读描述,用于回填 WafInfo.Signature。
func describeSignature(cs *compiledWafSignature) string {
	parts := make([]string, 0, 4)
	if cs.original.StatusCode != 0 {
		parts = append(parts, fmt.Sprintf("status=%d", cs.original.StatusCode))
	}
	if len(cs.original.Headers) > 0 {
		keys := make([]string, 0, len(cs.original.Headers))
		for k := range cs.original.Headers {
			keys = append(keys, k)
		}
		parts = append(parts, "headers=["+strings.Join(keys, ",")+"]")
	}
	if cs.original.BodyRegex != "" {
		parts = append(parts, "body_regex="+cs.original.BodyRegex)
	}
	if cs.original.Cookie != "" {
		parts = append(parts, "cookie="+cs.original.Cookie)
	}
	if len(parts) == 0 {
		return cs.original.Name
	}
	return cs.original.Name + " (" + strings.Join(parts, "; ") + ")"
}

// classifyWaf 根据 WAF 名称粗略分类,返回 cloud/appliance/cdn/saas/unknown。
func classifyWaf(name string) string {
	switch name {
	case "Cloudflare", "AWS WAF", "Akamai", "Imperva Incapsula", "Incapsula",
		"Fastly", "Edgecast", "StackPath", "MaxCDN", "Sucuri", "DOSarrest":
		return "cloud"
	case "AliYun Dun", "Tencent Cloud WAF":
		return "cloud"
	case "ModSecurity", "Wordfence":
		return "oss"
	case "F5 BIG-IP ASM", "Citrix Netscaler", "Barracuda WAF", "Fortinet FortiWeb",
		"Sophos UTM", "Juniper WebApp Secure", "Cisco ACE":
		return "appliance"
	case "Chaitin SafeLine", "Anheng MingYu", "NSFOCUS NIDS", "Sangfor WAF",
		"Venustech ADLab", "AnZhu SecDog":
		return "appliance"
	default:
		return "unknown"
	}
}

// normalizeTargetURL 规范化用户输入的 target 为带 scheme 的 URL。
// 接受 http://... / https://... / example.com / example.com:8443 等形式。
func normalizeTargetURL(target string) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("empty target")
	}
	if !strings.Contains(t, "://") {
		// 默认 http,HTTPS 由端口或显式 scheme 决定。
		t = "http://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("target has no host: %s", target)
	}
	return u.String(), nil
}
