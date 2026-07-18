// Package config 定义 HTTP 扫描通用配置。
// 本文件包含请求超时、并发数、代理设置、重试次数、重定向跟随等参数，
// 作为所有 HTTP 类检测模块（SQL、XSS、SSRF 等）的通用底座。
package config

// HTTPConfig 是 HTTP 扫描通用配置结构体。
type HTTPConfig struct {
	// Timeout 单次 HTTP 请求超时时间（秒）
	Timeout int
	// Concurrency HTTP 请求并发数
	Concurrency int
	// Proxy HTTP/HTTPS 代理地址（如 http://127.0.0.1:8080）
	Proxy string
	// MaxRetry 请求失败最大重试次数
	MaxRetry int
	// MaxRedirects 最大重定向跟随次数（-1 表示不跟随）
	MaxRedirects int
	// VerifyTLS 是否校验 TLS 证书
	VerifyTLS bool
	// DefaultHeaders 默认请求头（User-Agent、Accept 等）
	DefaultHeaders map[string]string
}

// NewHTTPConfig 创建并返回默认的 HTTPConfig 实例。
func NewHTTPConfig() *HTTPConfig {
	// TODO: 填充合理默认值（超时 10s、并发 20、重试 3、跟随 5 次）
	return &HTTPConfig{}
}

// Validate 校验 HTTPConfig 字段合法性。
func (h *HTTPConfig) Validate() error {
	// TODO: 校验 Timeout > 0、Concurrency > 0、MaxRetry >= 0
	// TODO: 校验 Proxy 格式（若非空）
	return nil
}
