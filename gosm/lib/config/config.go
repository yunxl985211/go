// Package config 提供全局配置结构体与各类漏洞检测的 Payload/规则集。
// 所有配置均为导出变量，供 lib/modules/ 中检测模块使用。
package config

import (
	"sync"
	"time"
)

// Config 主配置结构体
type Config struct {
	HTTP     HTTPConfig     `json:"http"`
	Scan     ScanConfig     `json:"scan"`
	WAF      WAFConfig      `json:"waf"`
	Brute    BruteConfig    `json:"brute"`
	Proxy    ProxyConfig    `json:"proxy"`
	API      APIConfig      `json:"api"`
	Database DatabaseConfig `json:"database"`
}

// HTTPConfig HTTP 客户端配置
type HTTPConfig struct {
	Timeout         time.Duration `json:"timeout"`
	MaxConns        int           `json:"maxConns"`
	UserAgent       string        `json:"userAgent"`
	FollowRedirects bool          `json:"followRedirects"`
	MaxRedirects    int           `json:"maxRedirects"`
	Proxy           string        `json:"proxy"`
}

// ScanConfig 扫描配置
type ScanConfig struct {
	Concurrency     int           `json:"concurrency"`
	PortTimeout     time.Duration `json:"portTimeout"`
	HostTimeout     time.Duration `json:"hostTimeout"`
	DefaultPorts    []int         `json:"defaultPorts"`
	EnableSYN       bool          `json:"enableSYN"`
	EnableCrawl     bool          `json:"enableCrawl"`
	CrawlDepth      int           `json:"crawlDepth"`
	CrawlMaxPages   int           `json:"crawlMaxPages"`
}

// WAFConfig WAF 检测与绕过配置
type WAFConfig struct {
	DetectEnabled  bool     `json:"detectEnabled"`
	BypassEnabled  bool     `json:"bypassEnabled"`
	BypassMethods  []string `json:"bypassMethods"`
	MaxRetries     int      `json:"maxRetries"`
}

// BruteConfig 爆破配置
type BruteConfig struct {
	Concurrency   int           `json:"concurrency"`
	Timeout       time.Duration `json:"timeout"`
	MaxAttempts   int           `json:"maxAttempts"`
	UserDict      string        `json:"userDict"`
	PassDict      string        `json:"passDict"`
	StopOnSuccess bool          `json:"stopOnSuccess"`
}

// ProxyConfig 代理配置
type ProxyConfig struct {
	Enabled  bool   `json:"enabled"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"`
}

// APIConfig API 配置
type APIConfig struct {
	Listen   string `json:"listen"`
	CORS     bool   `json:"cors"`
	Auth     bool   `json:"auth"`
	APIToken string `json:"apiToken"`
}

// DatabaseConfig 数据库检测配置
type DatabaseConfig struct {
	CheckMySQL  bool `json:"checkMySQL"`
	CheckMSSQL  bool `json:"checkMSSQL"`
	CheckRedis  bool `json:"checkRedis"`
	CheckMongo  bool `json:"checkMongo"`
	CheckPostgres bool `json:"checkPostgres"`
}

var (
	globalConfig *Config
	configOnce   sync.Once
	configMu     sync.RWMutex
)

// GetGlobalConfig 获取全局配置
func GetGlobalConfig() *Config {
	configOnce.Do(func() {
		globalConfig = DefaultConfig()
	})
	return globalConfig
}

// SetGlobalConfig 设置全局配置
func SetGlobalConfig(c *Config) {
	configMu.Lock()
	defer configMu.Unlock()
	globalConfig = c
}

// UpdateConfig 更新部分配置
func UpdateConfig(updater func(*Config)) {
	configMu.Lock()
	defer configMu.Unlock()
	updater(GetGlobalConfig())
}
