// Package config 文件 defaults.go：全局默认配置定义。
//
// 主要职责：
//   - 提供出厂默认配置 DefaultConfig
//   - 定义并发数、超时、重试、重定向等基础参数默认常量
package config

// 基础运行参数默认常量。
const (
	DefaultConcurrency    = 20     // 默认并发协程数
	DefaultTimeoutSeconds = 30     // 默认单请求超时秒数
	DefaultMaxRetry       = 2      // 默认失败重试次数
	DefaultMaxRedirects   = 5      // 默认最大重定向跟随次数
	DefaultLogLevel       = "info" // 默认日志级别
)

// DefaultConfig 返回 GOSM 出厂默认配置实例。
func DefaultConfig() *Config {
	return &Config{
		LogLevel: DefaultLogLevel,
		HTTP: HTTPConfig{
			TimeoutSeconds: DefaultTimeoutSeconds,
			Concurrency:    DefaultConcurrency,
			MaxRetry:       DefaultMaxRetry,
			MaxRedirects:   DefaultMaxRedirects,
			FollowRedirect: true,
		},
		Scan: ScanConfig{
			Concurrency:    DefaultConcurrency,
			TimeoutSeconds: DefaultTimeoutSeconds,
			MaxRetry:       DefaultMaxRetry,
			MaxRedirects:   DefaultMaxRedirects,
		},
	}
}
