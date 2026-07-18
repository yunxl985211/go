// Package vulnweb 中的 xss.go 提供 XSS Payload 库与上下文适配。
//
// 主要职责：
//   - 定义 XSS Payload 数据结构与上下文类型
//   - 提供内置 Payload 库的加载入口
//   - 提供基于上下文适配 Payload 的工具函数
package vulnweb

// XSSContext 表示 XSS 注入的上下文类型。
type XSSContext int

const (
	// XSSCtxHTML 表示 HTML 标签上下文。
	XSSCtxHTML XSSContext = iota
	// XSSCtxAttribute 表示属性上下文。
	XSSCtxAttribute
	// XSSCtxScript 表示 script 标签内部上下文。
	XSSCtxScript
	// XSSCtxURL 表示 URL 属性上下文（如 href）。
	XSSCtxURL
	// XSSCtxStyle 表示 style 属性上下文。
	XSSCtxStyle
)

// XSSPayload 表示一条 XSS Payload 定义。
type XSSPayload struct {
	// Name 表示 Payload 名称（如 reflect_basic_alert）。
	Name string
	// Payload 表示原始 Payload 字符串。
	Payload string
	// Context 表示该 Payload 适用的注入上下文。
	Context XSSContext
	// BypassWAF 表示该 Payload 是否针对 WAF 绕过设计。
	BypassWAF bool
	// Tags 表示 Payload 适用的标签集合。
	Tags []string
}

// LoadXSSPayloads 加载内置的 XSS Payload 库，返回 Payload 列表。
func LoadXSSPayloads() []XSSPayload {
	// 骨架实现：返回空列表。
	return nil
}

// AdaptPayload 根据给定上下文对 Payload 进行适配转换，返回适配后的 Payload。
func AdaptPayload(ctx XSSContext, payload string) string {
	// 骨架实现：直接返回原 Payload。
	_ = ctx
	return payload
}
