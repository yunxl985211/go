// Package config 定义 WAF 绕过全局配置。
// 本文件包含分片、编码、协议混淆等绕过策略的全局开关与参数阈值，
// 与 lib/tomp/waf 子包配合实现具体绕过逻辑。
package config

// WAFConfig 是 WAF 绕过全局配置结构体。
type WAFConfig struct {
	// EnableChunked 是否启用分片传输绕过
	EnableChunked bool
	// ChunkSize 分片大小（字节）
	ChunkSize int
	// EnableEncoding 是否启用编码绕过（URL、Unicode、Base64）
	EnableEncoding bool
	// Encodings 启用的编码类型列表
	Encodings []string
	// EnableProtocolConfusion 是否启用协议混淆
	EnableProtocolConfusion bool
	// HTTPVersionMixing 是否启用 HTTP 版本混用
	HTTPVersionMixing bool
	// CaseInsensitive 关键字大小写混淆开关
	CaseInsensitive bool
	// CommentInjection 内联注释注入开关（如 SQL `/**/`）
	CommentInjection bool
}

// NewWAFConfig 创建并返回默认的 WAFConfig 实例。
func NewWAFConfig() *WAFConfig {
	// TODO: 填充默认绕过策略开关与阈值
	return &WAFConfig{}
}

// Validate 校验 WAFConfig 字段合法性。
func (w *WAFConfig) Validate() error {
	// TODO: 若 EnableChunked 为 true，校验 ChunkSize > 0
	// TODO: 若 EnableEncoding 为 true，校验 Encodings 非空
	return nil
}
