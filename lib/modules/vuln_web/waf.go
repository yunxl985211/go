// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// waf.go 实现 Web 扫描 WAF 适配层：针对 Web 检测 Payload 自动应用 WAF 绕过策略。
// 同时定义 WAF 识别与绕过策略类型。
package vuln_web

import (
	"context"
	"time"
)

// WAFType 表示检测到的 WAF 类型。
type WAFType int

const (
	// WAFNone 表示未检测到 WAF。
	WAFNone WAFType = iota
	// WAFCloudflare 表示 Cloudflare WAF。
	WAFCloudflare
	// WAFModSecurity 表示 ModSecurity WAF。
	WAFModSecurity
	// WAFAliyunSLB 表示阿里云 SLB / WAF。
	WAFAliyunSLB
	// WAFBaiduCloud 表示百度云加速 WAF。
	WAFBaiduCloud
	// WAFSafeDog 表示安全狗 WAF。
	WAFSafeDog
	// WAFUnknown 表示未知 WAF（仅识别到拦截行为）。
	WAFUnknown
)

// WAFFeature 表示 WAF 识别特征。
type WAFFeature struct {
	// Type WAF 类型。
	Type WAFType
	// ServerHeaderWAF Server 响应头匹配特征（如 cloudflare）。
	ServerHeader string
	// CookieWAF Cookie 匹配特征（如 __cfduid）。
	Cookie string
	// BlockedResponse 拦截响应匹配特征（如状态码 403、特定页面）。
	BlockedResponse string
}

// WAFBypassStrategy 表示一条 WAF 绕过策略。
type WAFBypassStrategy struct {
	// TargetWAF 适用 WAF 类型；空表示通用。
	TargetWAF WAFType
	// CaseMutation 是否使用大小写变形（如 SeLeCt）。
	CaseMutation bool
	// InlineComment 是否使用内联注释（如 /*!50000SELECT*/）。
	InlineComment bool
	// DoubleEncoding 是否使用双重 URL 编码。
	DoubleEncoding bool
	// CharEncoding 是否使用字符编码变形（如 %0a 换行）。
	CharEncoding bool
	// WhitespacePadding 是否使用空白填充（如 SELECT     *）。
	WhitespacePadding bool
	// KeywordSubstitution 是否使用关键字替换（如 UNION -> UNIunionON）。
	KeywordSubstitution bool
	// HeaderSpoofing 是否伪造请求头（X-Forwarded-For / User-Agent）。
	HeaderSpoofing bool
}

// WAFAdapter WAF 适配层，负责识别目标 WAF 并对 Payload 应用绕过策略。
// 被本包其他 Detector 通过指针引用（避免嵌入导致循环依赖）。
type WAFAdapter struct {
	// TargetURL 目标 URL。
	TargetURL string
	// DetectedWAF 已识别的 WAF 类型；初始为 WAFNone。
	DetectedWAF WAFType
	// Strategies 绕过策略列表。
	Strategies []WAFBypassStrategy
	// Timeout WAF 探测与绕过测试超时。
	Timeout time.Duration
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewWAFAdapter 创建 WAF 适配器实例。
func NewWAFAdapter(targetURL string) *WAFAdapter {
	// TODO: 初始化 WAFAdapter，加载内置绕过策略
	return &WAFAdapter{
		TargetURL: targetURL,
		Strategies: []WAFBypassStrategy{
			{CaseMutation: true, InlineComment: true},
			{DoubleEncoding: true, WhitespacePadding: true},
		},
		Timeout: 10 * time.Second,
		ctx:     context.Background(),
	}
}

// Detect 执行 WAF 识别，返回检测到的 WAF 类型。
// 注意：此方法用于 WAF 识别本身，与 vuln_web.Detector 接口的语义不同。
func (w *WAFAdapter) Detect() (WAFType, error) {
	// TODO: 发送普通 Payload 与触发 Payload 对比响应
	// TODO: 检查 Server/Cookie/响应状态判断 WAF 类型
	return WAFNone, nil
}

// DetectWAF 是 Detect 的别名，明确语义为 WAF 识别。
func (w *WAFAdapter) DetectWAF() (WAFType, error) {
	// TODO: 委托给 Detect 实现
	return w.Detect()
}

// ApplyBypass 对单个 Payload 应用 WAF 绕过策略，返回变形后的 Payload。
func (w *WAFAdapter) ApplyBypass(payload string) string {
	// TODO: 根据 DetectedWAF 选择匹配的 Strategy
	// TODO: 按策略字段逐项变形 payload
	_ = payload
	return payload
}

// registerStrategy 注册一条绕过策略。
func (w *WAFAdapter) registerStrategy(s WAFBypassStrategy) {
	// TODO: 追加到 Strategies 列表
	w.Strategies = append(w.Strategies, s)
}

// loadDefaultStrategies 加载内置绕过策略库。
func (w *WAFAdapter) loadDefaultStrategies() []WAFBypassStrategy {
	// TODO: 加载针对各 WAF 类型的默认策略
	return w.Strategies
}

// WithContext 注入 context 用于取消与超时控制。
func (w *WAFAdapter) WithContext(ctx context.Context) *WAFAdapter {
	// TODO: 替换内部 ctx 并返回 w
	if ctx == nil {
		return w
	}
	w.ctx = ctx
	return w
}

