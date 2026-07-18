// Package vulnweb 中的 csrf.go 实现 CSRF 漏洞检测。
//
// 主要职责：
//   - 验证表单与接口的 CSRF 风险
//   - 识别缺失的 CSRF 令牌与 Referer 校验
//   - 对外暴露 Detect 接口，输出漏洞发现列表
package vulnweb

// CSRFDetector 是 CSRF 漏洞检测器，对目标站点的表单与接口进行 CSRF 风险验证。
type CSRFDetector struct {
	// checkToken 表示是否检查 CSRF 令牌。
	checkToken bool
	// checkReferer 表示是否检查 Referer 头校验。
	checkReferer bool
}

// NewCSRFDetector 创建并返回一个新的 CSRF 漏洞检测器实例。
func NewCSRFDetector() *CSRFDetector {
	return &CSRFDetector{
		checkToken:  true,
		checkReferer: true,
	}
}

// Detect 对指定目标站点进行 CSRF 漏洞检测，返回漏洞发现列表。
func (d *CSRFDetector) Detect(target string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = target
	return nil, nil
}
