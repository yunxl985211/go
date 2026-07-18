// Package example 提供 WAF 绕过与隧道能力的基础演示示例。
package example

import "gosm/lib/tomp/waf"

// RunDemo 演示隧道转发与 WAF 绕过的端到端流程。
// 包含：隧道构造、WAF 探测、策略匹配、Payload 应用等关键步骤。
func RunDemo() {
	// TODO: 构造 BypassConfig（隧道 + 编码轮次 + 默认 WAF 类型）
	cfg := waf.BypassConfig{
		DefaultWAFType:     waf.WAFUnknown,
		EnableSmuggling:    true,
		EnableFragmentation: true,
		EncodingRounds:     2,
	}

	// TODO: 创建 BypassManager
	mgr := waf.NewBypassManager(cfg)

	// TODO: 构造示例 payload 并调用 Apply
	_ = mgr

	// TODO: 打印 BypassResult 摘要（WAFType / 启用技术 / 大小变化 / 成功标志）
}
