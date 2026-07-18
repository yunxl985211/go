// Package config 文件 http.go：HTTP 扫描配置定义。
//
// 主要职责：
//   - 定义 HTTP 扫描相关的请求超时、并发数、重试次数、重定向跟随
//   - 定义代理配置（启用开关、地址、认证）
package config

// HTTPConfig 是 HTTP 扫描配置结构体。
type HTTPConfig struct {
	TimeoutSeconds int         `json:"timeout_seconds"` // 请求超时秒数
	Concurrency    int         `json:"concurrency"`     // 并发请求数
	MaxRetry       int         `json:"max_retry"`       // 失败重试次数
	MaxRedirects   int         `json:"max_redirects"`   // 最大重定向次数
	FollowRedirect bool        `json:"follow_redirect"` // 是否跟随重定向
	Proxy          ProxyConfig `json:"proxy"`           // 代理配置
}

// ProxyConfig 是 HTTP 代理配置结构体。
type ProxyConfig struct {
	Enabled  bool   `json:"enabled"`  // 是否启用代理
	URL      string `json:"url"`      // 代理地址
	Username string `json:"username"` // 代理认证用户名
	Password string `json:"password"` // 代理认证密码
}
