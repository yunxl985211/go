// Package config 定义文件上传漏洞检测配置。
// 本文件包含后缀绕过规则、解析漏洞 Payload、二次渲染检测配置，
// 覆盖 IIS、Nginx、Apache 等主流 Web 服务器的解析漏洞。
package config

// UploadConfig 是文件上传漏洞检测配置结构体。
type UploadConfig struct {
	// ExtensionBypass 后缀绕过规则（大小写、双写、空格、::$DATA 等）
	ExtensionBypass []string
	// ParseVulnPayloads 解析漏洞 Payload（IIS 解析、Nginx 解析、Apache 解析）
	ParseVulnPayloads []UploadPayload
	// EnableDoubleRender 是否启用二次渲染检测
	EnableDoubleRender bool
	// WebShellPayloads WebShell 内容 Payload（PHP、JSP、ASPX）
	WebShellPayloads []UploadPayload
	// MaxFileSize 测试上传文件最大字节数
	MaxFileSize int
}

// UploadPayload 表示一条文件上传检测 Payload。
type UploadPayload struct {
	// Filename 上传文件名（含绕过变体）
	Filename string
	// Content 文件内容（WebShell 代码）
	Content string
	// ContentType HTTP Content-Type 头
	ContentType string
	// TargetServer 目标服务器类型（iis、nginx、apache）
	TargetServer string
}

// NewUploadConfig 创建并返回默认的 UploadConfig 实例。
func NewUploadConfig() *UploadConfig {
	// TODO: 填充默认后缀绕过规则与解析漏洞 Payload
	return &UploadConfig{}
}

// Validate 校验 UploadConfig 字段合法性。
func (u *UploadConfig) Validate() error {
	// TODO: 校验 ExtensionBypass 非空
	// TODO: 校验 MaxFileSize > 0
	return nil
}
