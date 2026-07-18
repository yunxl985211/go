// Package config 定义 XSS 检测配置。
// 本文件包含反射型/存储型/DOM 型 Payload 与绕过变体，
// 支持基于回显标记的响应匹配与基于 headless 浏览器的 DOM 型检测。
package config

// XSSConfig 是 XSS 检测配置结构体。
type XSSConfig struct {
	// ReflectedPayloads 反射型 XSS Payload 集合
	ReflectedPayloads []string
	// StoredPayloads 存储型 XSS Payload 集合
	StoredPayloads []string
	// DOMPayloads DOM 型 XSS Payload 集合
	DOMPayloads []string
	// BypassVariants 绕过变体规则（编码、标签闭合、属性拼接）
	BypassVariants []string
	// EchoMarker 回显标记，用于响应中定位注入点
	EchoMarker string
	// CheckDOM 是否启用 DOM 型 XSS 检测（需 headless 浏览器）
	CheckDOM bool
}

// NewXSSConfig 创建并返回默认的 XSSConfig 实例。
func NewXSSConfig() *XSSConfig {
	// TODO: 填充默认反射/存储/DOM 型 Payload 与绕过变体
	return &XSSConfig{}
}

// Validate 校验 XSSConfig 字段合法性。
func (x *XSSConfig) Validate() error {
	// TODO: 校验三类 Payload 至少其一非空
	// TODO: 校验 EchoMarker 非空
	return nil
}
