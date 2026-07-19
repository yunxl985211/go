// Package config 提供无影漏洞扫描器的配置管理,
// 包括用户配置的加载/保存/重置,以及扫描策略 profile 的预设。
//
// 配置文件可写入用户目录 .shadowless/config.json,
// 但日志类绝对禁止写文件——本包不涉及日志落盘,
// logger 包亦严格保持内存态。
package config

const (
	// DefaultConcurrency 默认并发任务数。
	DefaultConcurrency = 50
	// DefaultTimeout 默认单请求超时(秒)。
	DefaultTimeout = 30
	// DefaultStrategy 默认扫描策略。
	DefaultStrategy = "normal"
	// DefaultPassivePort 默认被动监听端口。
	DefaultPassivePort = 8888
	// DefaultLogLevel 默认日志级别(与 logger.ParseLevel 对齐)。
	DefaultLogLevel = "INFO"
	// DefaultLogBufferSize 默认日志环形缓冲大小(字节,20MB),
	// 与 logger.DefaultBufferSize 保持一致。
	DefaultLogBufferSize = 20 * 1024 * 1024
)

// DefaultConfig 返回带默认值的 Config,Proxy/DNS 等可选字段为空。
func DefaultConfig() Config {
	return Config{
		Concurrency:   DefaultConcurrency,
		Timeout:       DefaultTimeout,
		Strategy:      DefaultStrategy,
		LogLevel:      DefaultLogLevel,
		PassivePort:   DefaultPassivePort,
		LogBufferSize: DefaultLogBufferSize,
	}
}
