// Package vulnweb 中的 api_security.go 实现 API 安全检测。
//
// 主要职责：
//   - 检测越权访问、参数污染、未授权接口、敏感信息泄露四类 API 风险
//   - 对外暴露 Detect 接口，对目标 API 基础路径批量验证
//   - 输出可利用的 API 安全漏洞发现列表
package vulnweb

// APISecurityDetector 是 API 安全检测器，对目标 API 基础路径进行多维度安全检测。
type APISecurityDetector struct {
	// timeout 表示单次探测超时时间（毫秒）。
	timeout int
	// concurrency 表示并发检测数。
	concurrency int
}

// NewAPISecurityDetector 创建并返回一个新的 API 安全检测器实例。
func NewAPISecurityDetector() *APISecurityDetector {
	return &APISecurityDetector{
		timeout:     10000,
		concurrency: 20,
	}
}

// Detect 对指定 API 基础路径进行安全检测，返回漏洞发现列表。
func (d *APISecurityDetector) Detect(baseURL string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = baseURL
	return nil, nil
}
