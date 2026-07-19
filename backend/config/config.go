package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config 是无影扫描器的全局配置,序列化为 JSON 存储在用户目录。
// 仅本配置文件可写入用户目录;日志类绝对禁止落盘。
type Config struct {
	// Concurrency 并发任务数(默认 50)。
	Concurrency int `json:"concurrency"`
	// Timeout 单请求超时秒数(默认 30)。
	Timeout int `json:"timeout"`
	// Strategy 扫描策略: safe/normal/aggressive(默认 normal)。
	Strategy string `json:"strategy"`
	// Proxy 代理地址,如 "http://127.0.0.1:8080"。
	Proxy string `json:"proxy"`
	// DNS 自定义 DNS 服务器地址,如 "8.8.8.8:53"。
	DNS string `json:"dns"`
	// LogLevel 日志级别: DEBUG/INFO/WARN/ERROR(默认 INFO)。
	LogLevel string `json:"logLevel"`
	// PassivePort 被动监听端口(默认 8888)。
	PassivePort int `json:"passivePort"`
	// LogBufferSize 日志环形缓冲大小,字节(默认 20MB)。
	LogBufferSize int `json:"logBufferSize"`

	// path 是配置文件路径,不参与序列化。
	// 为空时 Load/Save 使用用户目录下的默认路径。
	// 主要供测试与便携模式覆盖,通过 SetPath 设置。
	path string `json:"-"`
}

// Load 从用户目录 .shadowless/config.json 加载配置。
// 文件不存在时使用默认值,不返回错误。
// 缺失或非法(零值)的字段会被填上默认值,保证返回的 Config 始终可用。
func (c *Config) Load() error {
	path := c.path
	if path == "" {
		var err error
		path, err = defaultConfigPath()
		if err != nil {
			return err
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			defaults := DefaultConfig()
			defaults.path = path
			*c = defaults
			return nil
		}
		return err
	}

	var loaded Config
	if err := json.Unmarshal(data, &loaded); err != nil {
		return err
	}
	// 对零值字段填默认值,保证向后兼容。
	if loaded.Concurrency <= 0 {
		loaded.Concurrency = DefaultConcurrency
	}
	if loaded.Timeout <= 0 {
		loaded.Timeout = DefaultTimeout
	}
	if loaded.Strategy == "" {
		loaded.Strategy = DefaultStrategy
	}
	if loaded.LogLevel == "" {
		loaded.LogLevel = DefaultLogLevel
	}
	if loaded.PassivePort <= 0 {
		loaded.PassivePort = DefaultPassivePort
	}
	if loaded.LogBufferSize <= 0 {
		loaded.LogBufferSize = DefaultLogBufferSize
	}
	loaded.path = path
	*c = loaded
	return nil
}

// Save 将配置保存到用户目录 .shadowless/config.json。
// 目录不存在时会自动创建(权限 0700),文件权限 0600。
func (c *Config) Save() error {
	path := c.path
	if path == "" {
		var err error
		path, err = defaultConfigPath()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	c.path = path
	return nil
}

// Reset 将配置重置为默认值,保留已设置的 path。
func (c *Config) Reset() {
	path := c.path
	*c = DefaultConfig()
	c.path = path
}

// SetPath 覆盖配置文件路径,主要用于测试与便携模式。
// 设置为空字符串则恢复使用用户目录默认路径。
func (c *Config) SetPath(path string) {
	c.path = path
}

// Path 返回当前配置文件路径(Load/Save 后非空)。
func (c *Config) Path() string {
	return c.path
}

// defaultConfigPath 返回用户目录下 .shadowless/config.json 的完整路径。
func defaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".shadowless", "config.json"), nil
}
