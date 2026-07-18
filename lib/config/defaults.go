// Package config 提供全局默认配置定义。
// 本文件存放所有模块的出厂默认参数值（并发数、超时时间、重试次数等），
// 作为配置合并的基准，所有默认值仅驻留内存。
package config

// DefaultConfig 返回包含所有模块默认参数值的 Config 实例。
// 该函数返回的配置为深拷贝，调用方可安全修改。
func DefaultConfig() *Config {
	// TODO: 初始化各子配置结构体并填充默认值
	// TODO: HTTP 默认：超时 10s、并发 20、重试 3、跟随重定向 5 次
	// TODO: SQL/SSRF/CSRF 等模块默认 Payload 集与阈值
	// TODO: WAF 默认绕过策略开关
	// TODO: UA 池默认配置
	// TODO: 返回聚合好的 *Config 实例
	return &Config{}
}

// defaultHTTPConfig 返回 HTTP 扫描默认配置。
func defaultHTTPConfig() *HTTPConfig {
	// TODO: 填充 HTTP 默认参数（超时、并发、代理、重试、重定向）
	return &HTTPConfig{}
}

// defaultWAFConfig 返回 WAF 绕过默认配置。
func defaultWAFConfig() *WAFConfig {
	// TODO: 填充 WAF 默认绕过策略开关与阈值
	return &WAFConfig{}
}

// defaultUserAgentConfig 返回 UA 默认配置。
func defaultUserAgentConfig() *UserAgentConfig {
	// TODO: 加载默认 UA 池（嵌入式内置常见浏览器 UA）
	return &UserAgentConfig{}
}
