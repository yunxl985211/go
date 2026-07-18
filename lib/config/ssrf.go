// Package config 定义 SSRF 漏洞检测配置。
// 本文件包含内网探测地址段、协议复用、DNS 回调、Payload 集等参数，
// 支持常规回显型与 Blind SSRF（基于 DNSLog）检测。
package config

// SSRFConfig 是 SSRF 漏洞检测配置结构体。
type SSRFConfig struct {
	// IntranetCIDRs 内网探测地址段（如 127.0.0.0/8、10.0.0.0/8、192.168.0.0/16）
	IntranetCIDRs []string
	// Protocols 协议复用范围（file://、gopher://、dict:// 等）
	Protocols []string
	// DNSCallback DNS 回调地址（用于 Blind SSRF 检测）
	DNSCallback string
	// Payloads SSRF 检测 Payload 集合
	Payloads []string
	// MaxRedirects SSRF 链路最大重定向次数
	MaxRedirects int
	// EnableDNSLog 是否启用 DNSLog 回调检测
	EnableDNSLog bool
}

// NewSSRFConfig 创建并返回默认的 SSRFConfig 实例。
func NewSSRFConfig() *SSRFConfig {
	// TODO: 填充默认内网 CIDR、协议列表、Payload 集
	return &SSRFConfig{}
}

// Validate 校验 SSRFConfig 字段合法性。
func (s *SSRFConfig) Validate() error {
	// TODO: 校验 IntranetCIDRs 格式（CIDR 表示法）
	// TODO: 若 EnableDNSLog 为 true，校验 DNSCallback 域名格式
	return nil
}
