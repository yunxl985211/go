// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// ssrf.go 实现 SSRF 漏洞检测：内网探测、协议复用、DNS 回调、盲打检测。
package vuln_web

import (
	"context"
	"time"
)

// SSRFPayloadType 表示 SSRF Payload 的检测策略类型。
type SSRFPayloadType int

const (
	// SSRFTypeInternal 表示内网地址探测类 Payload。
	SSRFTypeInternal SSRFPayloadType = iota
	// SSRFTypeProtocol 表示协议复用类 Payload（file://、gopher://、dict://）。
	SSRFTypeProtocol
	// SSRFTypeDNSCallback 表示 DNS 回调类 Payload（依赖外部 DNSLog）。
	SSRFTypeDNSCallback
	// SSRFTypeBlind 表示盲打检测类 Payload（仅观察时间/状态差异）。
	SSRFTypeBlind
)

// SSRFPayload 表示单个 SSRF 测试 Payload。
type SSRFPayload struct {
	// Type 检测策略类型。
	Type SSRFPayloadType
	// URL 注入到目标参数的 URL 字符串。
	URL string
	// ExpectPattern 期望命中特征（如 "root:x:0" 表示 file 协议读取 /etc/passwd）。
	ExpectPattern string
	// CallbackDomain DNS 回调域名（仅 SSRFTypeDNSCallback 使用）。
	CallbackDomain string
}

// SSRFDetector SSRF 漏洞检测器，实现 Detector 接口。
type SSRFDetector struct {
	// TargetURL 目标 URL。
	TargetURL string
	// Params 待测试的参数列表（识别疑似 URL 类参数）。
	Params []Input
	// Payloads SSRF 测试 Payload 列表。
	Payloads []SSRFPayload
	// DNSCallbackAddr DNS 回调服务地址（用于盲打检测）。
	DNSCallbackAddr string
	// Timeout 单次测试超时。
	Timeout time.Duration
	// Concurrency 并发测试数。
	Concurrency int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewSSRFDetector 创建 SSRF 检测器实例。
func NewSSRFDetector(targetURL string, params []Input) *SSRFDetector {
	// TODO: 初始化 SSRFDetector，加载内置 Payload 库
	return &SSRFDetector{
		TargetURL:   targetURL,
		Params:      params,
		Payloads:    loadSSRFPayloads(),
		Timeout:     15 * time.Second,
		Concurrency: 5,
		ctx:         context.Background(),
	}
}

// Name 返回检测器名称 "ssrf"。
func (d *SSRFDetector) Name() string { return "ssrf" }

// Detect 执行 SSRF 检测，返回发现的漏洞列表。
// 实现 vuln_web.Detector 接口。
func (d *SSRFDetector) Detect(ctx context.Context) ([]WebVulnerability, error) {
	// TODO: 筛选疑似 URL 类参数（如 url=、target=、image=）
	// TODO: 按 Payload.Type 分派到对应检测方法
	_ = ctx
	return nil, nil
}

// detectInternal 使用内网地址 Payload 探测 SSRF。
func (d *SSRFDetector) detectInternal(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 http://127.0.0.1、http://192.168.x.x 等内网地址
	// TODO: 比对响应差异判断是否成功请求内网
	_ = param
	return nil, nil
}

// detectProtocol 使用协议复用类 Payload 检测 SSRF。
func (d *SSRFDetector) detectProtocol(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 file:///etc/passwd、gopher:// 等协议 Payload
	// TODO: 检查响应中是否包含 ExpectPattern 命中特征
	_ = param
	return nil, nil
}

// detectDNSCallback 使用 DNS 回调类 Payload 检测盲打 SSRF。
func (d *SSRFDetector) detectDNSCallback(param Input) ([]WebVulnerability, error) {
	// TODO: 注入 http://<随机>.<DNSCallbackAddr> 类 Payload
	// TODO: 查询 DNSCallbackAddr DNS 查询日志判断是否命中
	_ = param
	return nil, nil
}

// detectBlind 使用盲打方式检测 SSRF（基于响应差异或耗时）。
func (d *SSRFDetector) detectBlind(param Input) ([]WebVulnerability, error) {
	// TODO: 注入可控延迟的内网地址（如大文件下载）
	// TODO: 通过响应耗时差异判断是否触发 SSRF
	_ = param
	return nil, nil
}

// loadSSRFPayloads 加载内置 SSRF Payload 库。
func loadSSRFPayloads() []SSRFPayload {
	// TODO: 加载完整 Payload 列表
	return []SSRFPayload{
		{Type: SSRFTypeInternal, URL: "http://127.0.0.1"},
		{Type: SSRFTypeProtocol, URL: "file:///etc/passwd", ExpectPattern: "root:"},
	}
}

// WithContext 注入 context 用于取消与超时控制。
func (d *SSRFDetector) WithContext(ctx context.Context) *SSRFDetector {
	// TODO: 替换内部 ctx 并返回 d
	if ctx == nil {
		return d
	}
	d.ctx = ctx
	return d
}

