// Package vulnweb 中的 rce.go 实现 RCE 代码注入检测与 Payload 库。
//
// 主要职责：
//   - 提供 RCE 漏洞检测器与 Payload 数据结构
//   - 加载内置 RCE Payload 库
//   - 对外暴露 Detect 接口，按参数批量验证并输出漏洞发现列表
package vulnweb

// RCEPayload 表示一条 RCE 代码注入 Payload 定义。
type RCEPayload struct {
	// Name 表示 Payload 名称（如 php_eval、java_runtime_exec）。
	Name string
	// Payload 表示原始 Payload 字符串。
	Payload string
	// Language 表示目标语言（php/java/python/node，空表示通用）。
	Language string
	// Technique 表示注入技术（eval/system/exec/include）。
	Technique string
}

// RCEDetector 是 RCE 代码注入检测器，对目标 URL 的参数进行多语言 RCE 检测。
type RCEDetector struct {
	// payloads 表示已加载的 RCE Payload 列表。
	payloads []RCEPayload
	// timeout 表示单次探测超时时间（毫秒）。
	timeout int
}

// NewRCEDetector 创建并返回一个新的 RCE 代码注入检测器实例。
func NewRCEDetector() *RCEDetector {
	return &RCEDetector{
		payloads: LoadRCEPayloads(),
		timeout:  10000,
	}
}

// Detect 对指定目标 URL 的参数集合进行 RCE 代码注入检测，返回漏洞发现列表。
func (d *RCEDetector) Detect(target string, params map[string]string) ([]VulnFinding, error) {
	// 骨架实现：返回空结果。
	_ = target
	_ = params
	return nil, nil
}

// LoadRCEPayloads 加载内置的 RCE 代码注入 Payload 库，返回 Payload 列表。
func LoadRCEPayloads() []RCEPayload {
	// 骨架实现：返回空列表。
	return nil
}
