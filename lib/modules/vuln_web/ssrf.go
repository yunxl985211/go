// Package vulnweb 中的 ssrf.go 实现 SSRF 漏洞检测。
//
// 主要职责：
//   - 支持内网探测、协议复用、DNS 回调、盲打四种检测模式
//   - 对外暴露 Detect 接口，按参数批量验证 SSRF 风险
//   - 输出可利用的 SSRF 漏洞发现列表
package vulnweb

// SSRFDetector 是 SSRF 漏洞检测器，对目标 URL 的参数进行多模式 SSRF 检测。
type SSRFDetector struct {
	// callbackDomain 表示 DNS 回调监听域名。
	callbackDomain string
	// timeout 表示单次探测超时时间（毫秒）。
	timeout int
}

// NewSSRFDetector 创建并返回一个新的 SSRF 漏洞检测器实例。
func NewSSRFDetector() *SSRFDetector {
	return &SSRFDetector{
		timeout: 10000,
	}
}

// Detect 对指定目标 URL 的参数集合进行 SSRF 检测，返回漏洞发现列表。
func (d *SSRFDetector) Detect(target string, params map[string]string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = target
	_ = params
	return nil, nil
}
