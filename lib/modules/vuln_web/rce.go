// Package vuln_web 实现 GOSM Web 漏洞扫描模块。
//
// rce.go 实现 RCE（远程命令/代码执行）检测的共享类型与辅助工具，
// 被 command_injection.go 使用，包含 RCE 类型枚举与 Payload 模型。
package vuln_web

// RCEType 表示 RCE 的具体子类型。
type RCEType int

const (
	// RCETypeEcho 表示回显型命令注入（输出命令执行结果）。
	RCETypeEcho RCEType = iota
	// RCETypeBlind 表示盲注型命令注入（通过延时/网络外带判断）。
	RCETypeBlind
	// RCETypeCodeExec 表示代码执行（PHP eval/assert、Python exec 等）。
	RCETypeCodeExec
)

// String 返回 RCE 类型的人类可读名称。
func (t RCEType) String() string {
	// TODO: 返回枚举名映射字符串
	switch t {
	case RCETypeEcho:
		return "echo"
	case RCETypeBlind:
		return "blind"
	case RCETypeCodeExec:
		return "code-exec"
	default:
		return "unknown"
	}
}

// RCEPayload 表示单个 RCE 测试 Payload。
type RCEPayload struct {
	// Type RCE 类型。
	Type RCEType
	// OS 适配的目标操作系统（linux/windows/universal）。
	OS string
	// Payload 具体的注入 Payload 字符串。
	Payload string
	// ExpectPattern 期望命中特征（如 marker 字符串）。
	ExpectPattern string
	// ExpectDelay 延时盲注期望的延迟阈值（毫秒）。
	ExpectDelay int
	// Language 适配的代码语言（php/jsp/asp/python），仅 RCETypeCodeExec 使用。
	Language string
}

// rcePayloads 内置 RCE Payload 列表。
var rcePayloads = []RCEPayload{
	// TODO: 加载完整 Payload 列表
	{Type: RCETypeEcho, OS: "linux", Payload: ";echo rce_marker", ExpectPattern: "rce_marker"},
	{Type: RCETypeBlind, OS: "linux", Payload: ";sleep 5", ExpectDelay: 5000},
	{Type: RCETypeCodeExec, OS: "universal", Payload: "${@print('rce_marker')}", ExpectPattern: "rce_marker", Language: "php"},
}

// loadRCEPayloads 加载内置 RCE Payload 库。
func loadRCEPayloads() []RCEPayload {
	// TODO: 从 embed 资源加载完整 Payload 列表
	return rcePayloads
}

// generateRandomMarker 生成本次扫描使用的唯一 marker 字符串。
func generateRandomMarker() string {
	// TODO: 基于时间戳与随机数生成 8-12 位唯一标记
	return "rce_marker"
}

