// Package config 统一管理所有模块的配置项与默认值，
// 覆盖 HTTP、各类 Web 漏洞检测、WAF 绕过、API 安全等全场景配置。
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Config 全局配置，所有子模块共享
type Config struct {
	HTTP        HTTPConfig        `json:"http"`
	Scan        ScanConfig        `json:"scan"`
	Passive     PassiveConfig     `json:"passive"`
	WAF         WAFConfig         `json:"waf"`
	Proxy       ProxyConfig       `json:"proxy"`
	Burp        BurpConfig        `json:"burp"`
	Modules     ModulesConfig     `json:"modules"`
	Plugins     PluginsConfig     `json:"plugins"`
	Report      ReportConfig      `json:"report"`
	LogLevel    string            `json:"log_level"`
}

// HTTPConfig HTTP 引擎配置
type HTTPConfig struct {
	ListenAddr      string        `json:"listen_addr"`       // 后端本地 HTTP 服务监听地址
	DefaultTimeout  time.Duration `json:"default_timeout"`   // 默认请求超时
	MaxIdleConns    int           `json:"max_idle_conns"`    // 最大空闲连接数
	MaxConnsPerHost int           `json:"max_conns_per_host"`// 单 host 最大连接数
	TLSInsecure     bool          `json:"tls_insecure"`      // 跳过 TLS 证书校验
	FollowRedirects int           `json:"follow_redirects"`  // 最大重定向次数
	UserAgents      []string      `json:"user_agents"`       // 自定义 UA 池
}

// ScanConfig 扫描通用配置
type ScanConfig struct {
	Concurrency    int           `json:"concurrency"`     // 全局默认并发数
	TaskQueueSize  int           `json:"task_queue_size"` // 任务队列大小
	Retry          int           `json:"retry"`           // 默认重试次数
	Timeout        time.Duration `json:"timeout"`         // 默认超时
	MaxTargets     int           `json:"max_targets"`     // 单任务最大目标数
	ExcludePrivate bool          `json:"exclude_private"` // 是否排除私网地址
}

// PassiveConfig 被动扫描配置
type PassiveConfig struct {
	Enable       bool   `json:"enable"`
	ProxyAddr    string `json:"proxy_addr"`    // 代理监听地址
	MirrorAddr   string `json:"mirror_addr"`   // 流量镜像监听地址
	BurpUpstream string `json:"burp_upstream"` // Burp 上游代理地址
	MaxBodySize  int64  `json:"max_body_size"` // 单流量最大 body 缓存
	EnableTLS    bool   `json:"enable_tls"`    // 是否启用 TLS MITM
	CertFile     string `json:"cert_file"`     // MITM 证书文件（仅内存时为空）
	KeyFile      string `json:"key_file"`      // MITM 私钥文件（仅内存时为空）
}

// WAFConfig WAF 绕过配置
type WAFConfig struct {
	Enable          bool     `json:"enable"`
	Strategies      []string `json:"strategies"`       // 启用的绕过策略：encoding/chunked/smuggling/hpp/protocol
	EncodingDepth   int      `json:"encoding_depth"`   // 编码层数
	ChunkSize       int      `json:"chunk_size"`       // 分片大小
	MaxPayloadSize  int      `json:"max_payload_size"` // 单次 Payload 最大混淆后大小
	AutoDetect      bool     `json:"auto_detect"`      // 自动探测 WAF 类型
}

// ProxyConfig 代理与隧道配置
type ProxyConfig struct {
	Chain         []ProxyNode `json:"chain"`         // 代理链
	RotateBy      string      `json:"rotate_by"`     // 轮换策略：request/time
	RotateEvery   int         `json:"rotate_every"`  // 每 N 个请求或 N 秒轮换
	Nodes         []ProxyNode `json:"nodes"`         // 代理节点池
}

// ProxyNode 代理节点
type ProxyNode struct {
	URL      string `json:"url"`
	Scheme   string `json:"scheme"`   // http/socks4/socks5
	Username string `json:"username"`
	Password string `json:"password"`
	Timeout  time.Duration `json:"timeout"`
}

// BurpConfig Burp Suite 联动配置
type BurpConfig struct {
	Enable           bool   `json:"enable"`
	APIBase          string `json:"api_base"`          // Burp REST API 地址
	APIKey           string `json:"api_key"`           // Burp API Key
	ListenAddr       string `json:"listen_addr"`       // 接收 Burp 流量的代理监听地址
	AutoPush         bool   `json:"auto_push"`         // 自动推送扫描目标至 Burp
	PushOnFind       bool   `json:"push_on_find"`      // 发现疑似漏洞时自动推送
}

// ModulesConfig 各业务模块开关
type ModulesConfig struct {
	Discovery  ModuleSwitch `json:"discovery"`
	VulnSys    ModuleSwitch `json:"vuln_sys"`
	VulnWeb    ModuleSwitch `json:"vuln_web"`
	Brute      ModuleSwitch `json:"brute"`
	Database   ModuleSwitch `json:"database"`
	Container  ModuleSwitch `json:"container"`
	Compliance ModuleSwitch `json:"compliance"`
}

// ModuleSwitch 模块开关
type ModuleSwitch struct {
	Enable    bool     `json:"enable"`
	Excluded  []string `json:"excluded"`  // 排除的子项
	Included  []string `json:"included"`  // 仅启用的子项（优先级高于 excluded）
	Intensity string   `json:"intensity"` // 扫描强度：low/normal/high
}

// PluginsConfig 插件系统配置
type PluginsConfig struct {
	EnableYAML  bool     `json:"enable_yaml"`
	EnableJSON  bool     `json:"enable_json"`
	EnableNASL  bool     `json:"enable_nasl"`
	EnablePython bool    `json:"enable_python"`
	LoadDirs    []string `json:"load_dirs"` // 插件加载目录
	Excluded    []string `json:"excluded"`  // 排除的插件名
}

// ReportConfig 报告配置
type ReportConfig struct {
	DefaultFormat string   `json:"default_format"` // html/pdf/excel/word
	Formats       []string `json:"formats"`
	Template      string   `json:"template"` // 报告模板
	IncludeEvidence bool   `json:"include_evidence"`
	IncludeRemediation bool `json:"include_remediation"`
}

// global 默认配置与用户配置合并存储
var (
	globalMu     sync.RWMutex
	globalConfig *Config
)

// Load 加载配置：优先从文件加载，否则使用默认配置
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		// 合并默认值
		cfg.mergeDefaults()
	}
	globalMu.Lock()
	globalConfig = cfg
	globalMu.Unlock()
	return cfg, nil
}

// Global 返回全局配置实例
func Global() *Config {
	globalMu.RLock()
	defer globalMu.RUnlock()
	if globalConfig == nil {
		return Default()
	}
	return globalConfig
}

// SetGlobal 设置全局配置
func SetGlobal(cfg *Config) {
	globalMu.Lock()
	globalConfig = cfg
	globalMu.Unlock()
}

// mergeDefaults 合并默认值，对未设置的项填充默认值
func (c *Config) mergeDefaults() {
	def := Default()
	if c.HTTP.ListenAddr == "" {
		c.HTTP.ListenAddr = def.HTTP.ListenAddr
	}
	if c.HTTP.DefaultTimeout == 0 {
		c.HTTP.DefaultTimeout = def.HTTP.DefaultTimeout
	}
	if c.HTTP.MaxIdleConns == 0 {
		c.HTTP.MaxIdleConns = def.HTTP.MaxIdleConns
	}
	if c.Scan.Concurrency == 0 {
		c.Scan.Concurrency = def.Scan.Concurrency
	}
	if c.Passive.ProxyAddr == "" {
		c.Passive.ProxyAddr = def.Passive.ProxyAddr
	}
	if c.LogLevel == "" {
		c.LogLevel = def.LogLevel
	}
}

// Validate 校验配置合法性
func (c *Config) Validate() error {
	if c.HTTP.ListenAddr == "" {
		return fmt.Errorf("http.listen_addr is required")
	}
	if c.Scan.Concurrency <= 0 {
		return fmt.Errorf("scan.concurrency must be > 0")
	}
	return nil
}

// Snapshot 返回配置的可序列化副本（隐藏敏感字段）
func (c *Config) Snapshot() Config {
	globalMu.RLock()
	defer globalMu.RUnlock()
	cp := *c
	// 隐藏密钥类字段
	cp.Burp.APIKey = "***"
	for i := range cp.Proxy.Nodes {
		cp.Proxy.Nodes[i].Password = "***"
	}
	for i := range cp.Proxy.Chain {
		cp.Proxy.Chain[i].Password = "***"
	}
	return cp
}
