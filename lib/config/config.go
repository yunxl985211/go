// Package config 是 Gosm 的统一配置管理入口。
// Gosm 遵循零本地日志设计，配置仅存于内存；用户可在 UI 上自定义并热加载。
// 本包负责配置加载、解析、合并、校验，defaults.go 存放出厂默认值，user_settings.go 管理用户个性化配置。
package config

import (
	"sync"
)

// Config 是全局配置根结构，聚合所有模块的配置项。
type Config struct {
	mu sync.RWMutex

	HTTP       HTTPConfig       `json:"http"`
	Scan       ScanConfig       `json:"scan"`
	Discovery  DiscoveryConfig  `json:"discovery"`
	WAF        WAFConfig        `json:"waf"`
	Proxy      ProxyConfig      `json:"proxy"`
	WebVuln    WebVulnConfig    `json:"web_vuln"`
	Brute      BruteConfig      `json:"brute"`
	Database   DatabaseConfig   `json:"database"`
	Container  ContainerConfig  `json:"container"`
	Compliance ComplianceConfig `json:"compliance"`
	API        APIConfig        `json:"api"`
	Burp       BurpConfig       `json:"burp"`
	User       UserSettings     `json:"user"`
}

// Load 加载全局配置。由于零本地日志设计，这里直接返回出厂默认值与用户内存配置的合并结果。
// 后续 UI 可通过 HTTP 接口修改并热加载。
func Load() *Config {
	c := &Config{}
	c.applyDefaults()
	c.User = defaultUserSettings()
	return c
}

// Snapshot 返回配置的只读快照（深拷贝），便于业务层安全读取。
func (c *Config) Snapshot() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	// 简单值类型直接返回拷贝
	cfg := *c
	return cfg
}

// Update 在锁保护下更新配置，供 controller 调用实现热加载。
func (c *Config) Update(fn func(c *Config)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(c)
}
