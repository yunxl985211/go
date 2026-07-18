// Package vulnweb 中的 login.go 实现未授权访问检测。
//
// 主要职责：
//   - 检测登录绕过、接口未授权、弱口令三类风险
//   - 对外暴露 Detect 接口，对目标站点进行批量验证
//   - 输出可利用的未授权访问漏洞发现列表
package vulnweb

// UnauthorizedAccessDetector 是未授权访问检测器，对目标站点进行登录绕过与接口未授权检测。
type UnauthorizedAccessDetector struct {
	// commonPaths 表示内置的常见未授权接口路径集合。
	commonPaths []string
	// timeout 表示单次探测超时时间（毫秒）。
	timeout int
}

// NewUnauthorizedAccessDetector 创建并返回一个新的未授权访问检测器实例。
func NewUnauthorizedAccessDetector() *UnauthorizedAccessDetector {
	return &UnauthorizedAccessDetector{
		timeout: 10000,
	}
}

// Detect 对指定目标站点进行未授权访问检测，返回漏洞发现列表。
func (d *UnauthorizedAccessDetector) Detect(target string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = target
	return nil, nil
}
