// Package waf 实现 WAF 绕过核心能力（Payload 混淆生成器子模块）。
package waf

// WAFType 表示目标 WAF 产品的类型枚举。
type WAFType string

const (
	// WAFCloudflare 表示 Cloudflare WAF。
	WAFCloudflare WAFType = "cloudflare"
	// WAFModSecurity 表示 ModSecurity（OWASP CRS）。
	WAFModSecurity WAFType = "modsecurity"
	// WAFAliyun 表示阿里云 WAF。
	WAFAliyun WAFType = "aliyun"
	// WAFTencent 表示腾讯云 WAF。
	WAFTencent WAFType = "tencent"
	// WAFUnknown 表示未识别的 WAF。
	WAFUnknown WAFType = "unknown"
)

// PayloadGenerator 基于目标 WAF 类型自动生成适配的混淆 Payload。
// 内置针对主流 WAF 的绕过规则库，可按 SQLi / XSS / RCE 等场景生成多变体 Payload。
type PayloadGenerator struct {
	// wafType 当前目标 WAF 类型。
	wafType WAFType
	// encoder 关联的编码混淆器。
	encoder *EncodingTricks
}

// NewPayloadGenerator 构造 Payload 生成器实例。
func NewPayloadGenerator(wafType WAFType, encoder *EncodingTricks) *PayloadGenerator {
	return &PayloadGenerator{wafType: wafType, encoder: encoder}
}

// GenerateSQLi 生成 SQL 注入混淆 Payload。
func (p *PayloadGenerator) GenerateSQLi(base string) []string {
	// TODO: 按 wafType 选择注释符变形、大小写混合、内联注释、HPP 等
	// TODO: 调用 encoder.Variants 生成多编码变体
	return nil
}

// GenerateXSS 生成 XSS 混淆 Payload。
func (p *PayloadGenerator) GenerateXSS(base string) []string {
	// TODO: 标签/属性变形、事件处理器组合、SVG/JS 注释绕过
	return nil
}

// GenerateRCE 生成命令执行混淆 Payload。
func (p *PayloadGenerator) GenerateRCE(base string) []string {
	// TODO: 通配符变形、变量拼接、IFS 分隔、Base64 包装
	return nil
}

// Generate 通用 Payload 生成入口，按场景分发。
func (p *PayloadGenerator) Generate(scene, base string) []string {
	// TODO: 根据 scene 路由到 SQLi/XSS/RCE 生成器
	return nil
}

