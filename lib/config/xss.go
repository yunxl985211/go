// Package config 文件 xss.go：XSS 检测配置定义。
//
// 主要职责：
//   - 定义 XSS Payload 集与绕过变体规则
//   - 定义上下文适配规则（html/js/attr）
package config

// XSSConfig 是 XSS 检测配置结构体。
type XSSConfig struct {
	Payloads       []string `json:"payloads"`        // XSS Payload 集
	BypassVariants []string `json:"bypass_variants"` // 绕过变体规则
	Contexts       []string `json:"contexts"`        // 上下文适配，如 html/js/attr
}
