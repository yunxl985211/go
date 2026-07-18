// Package vulnweb 中的 sql_injection.go 实现 SQL 注入检测。
//
// 主要职责：
//   - 支持报错注入、布尔盲注、时间盲注、堆叠注入、宽字节注入五种检测模式
//   - 内置 300+ Payload 覆盖主流数据库与场景
//   - 对外暴露 Detect 接口，按参数批量验证并输出漏洞发现列表
package vulnweb

// SQLInjectionDetector 是 SQL 注入检测器，对目标 URL 的参数进行多模式注入检测。
type SQLInjectionDetector struct {
	// payloads 表示已加载的 SQL 注入 Payload 列表。
	payloads []SQLPayload
	// timeout 表示单次探测超时时间（毫秒）。
	timeout int
}

// NewSQLInjectionDetector 创建并返回一个新的 SQL 注入检测器实例。
func NewSQLInjectionDetector() *SQLInjectionDetector {
	return &SQLInjectionDetector{
		payloads: LoadSQLPayloads(),
		timeout:  10000,
	}
}

// Detect 对指定目标 URL 的参数集合进行 SQL 注入检测，返回漏洞发现列表。
func (d *SQLInjectionDetector) Detect(target string, params map[string]string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = target
	_ = params
	return nil, nil
}
