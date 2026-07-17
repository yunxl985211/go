package config

// 以下结构体定义各专项模块的配置项，字段命名采用 snake_case 风格的 JSON tag 便于前后端互通。

// HTTPConfig 是 HTTP 协议引擎配置：连接池、超时、自定义请求头等。
type HTTPConfig struct {
	TimeoutSec         int               `json:"timeout_sec"`
	DialTimeoutSec     int               `json:"dial_timeout_sec"`
	MaxIdleConns       int               `json:"max_idle_conns"`
	IdleConnTimeoutSec int               `json:"idle_conn_timeout_sec"`
	FollowRedirects    bool              `json:"follow_redirects"`
	MaxRedirects       int               `json:"max_redirects"`
	DefaultHeaders     map[string]string `json:"default_headers"`
	UserAgent          string            `json:"user_agent"`
	VerifyTLS          bool              `json:"verify_tls"`
}

// ScanConfig 是扫描调度全局参数。
type ScanConfig struct {
	MaxConcurrentTasks int `json:"max_concurrent_tasks"`
	WorkersPerTask     int `json:"workers_per_task"`
	TaskTimeoutSec     int `json:"task_timeout_sec"`
	RetryCount         int `json:"retry_count"`
	RetryBackoffMs     int `json:"retry_backoff_ms"`
}

// DiscoveryConfig 是资产发现模块配置。
type DiscoveryConfig struct {
	HostDiscoveryMethod string `json:"host_discovery_method"` // icmp | tcp-syn | arp | udp
	PortScanMode        string `json:"port_scan_mode"`        // connect | syn
	PortScanTopPorts    int    `json:"port_scan_top_ports"`   // 0 表示全端口
	PortScanConcurrency int    `json:"port_scan_concurrency"`
	PortScanTimeoutMs   int    `json:"port_scan_timeout_ms"`
	OSFingerprint       bool   `json:"os_fingerprint"`
	ServiceFingerprint  bool   `json:"service_fingerprint"`
}

// WAFConfig 是 WAF 绕过模块配置。
type WAFConfig struct {
	Enabled             bool     `json:"enabled"`
	EncodingMix         bool     `json:"encoding_mix"`
	ChunkTransfer       bool     `json:"chunk_transfer"`
	RequestSmuggling    bool     `json:"request_smuggling"`
	ParamPollution      bool     `json:"param_pollution"`
	ProtocolVariant     bool     `json:"protocol_variant"`
	ObfuscateIntensity  string   `json:"obfuscate_intensity"` // light | medium | deep
	EncodingTypes       []string `json:"encoding_types"`
}

// ProxyConfig 是隧道代理配置。
type ProxyConfig struct {
	Enabled       bool     `json:"enabled"`
	Chain         []string `json:"chain"`          // 代理链，如 ["socks5://1.2.3.4:1080","http://5.6.7.8:8080"]
	RotationMode  string   `json:"rotation_mode"`  // off | by_count | by_time
	RotateEvery   int      `json:"rotate_every"`   // 切换阈值
	TLSEncryption bool     `json:"tls_encryption"`
}

// WebVulnConfig 聚合各类 Web 漏洞检测配置。
type WebVulnConfig struct {
	CrawlDepth       int  `json:"crawl_depth"`
	CrawlMaxPages    int  `json:"crawl_max_pages"`
	AutoFillForms    bool `json:"auto_fill_forms"`
	KeepSession      bool `json:"keep_session"`
	SQLi             bool `json:"sqli"`
	XSS              bool `json:"xss"`
	CSRF             bool `json:"csrf"`
	SSRF             bool `json:"ssrf"`
	FileUpload       bool `json:"file_upload"`
	CommandInjection bool `json:"command_injection"`
	XXE              bool `json:"xxe"`
	UnauthorizedAPI  bool `json:"unauthorized_api"`
}

// BruteConfig 是爆破模块配置。
type BruteConfig struct {
	SSH     bool `json:"ssh"`
	FTP     bool `json:"ftp"`
	SMB     bool `json:"smb"`
	RDP     bool `json:"rdp"`
	WebForm bool `json:"web_form"`
	MaxThreadsPerTarget int `json:"max_threads_per_target"`
	TimeoutSec          int `json:"timeout_sec"`
}

// DatabaseConfig 是数据库安全检测配置。
type DatabaseConfig struct {
	MySQL      bool `json:"mysql"`
	SQLServer  bool `json:"sql_server"`
	Redis      bool `json:"redis"`
	PostgreSQL bool `json:"postgresql"`
	MongoDB    bool `json:"mongodb"`
}

// ContainerConfig 是容器安全审计配置。
type ContainerConfig struct {
	Docker     bool `json:"docker"`
	Kubernetes bool `json:"kubernetes"`
}

// ComplianceConfig 是合规审计配置。
type ComplianceConfig struct {
	Standard string `json:"standard"` // cis | dengbao
	Linux    bool   `json:"linux"`
	Windows  bool   `json:"windows"`
}

// APIConfig 是 API 安全检测配置。
type APIConfig struct {
	Enabled          bool   `json:"enabled"`
	SpecURL          string `json:"spec_url"`
	TestUnauthorized bool   `json:"test_unauthorized"`
	TestBOLA         bool   `json:"test_bola"`
}

// BurpConfig 是 Burp Suite 双向联动配置。
type BurpConfig struct {
	PassiveListenAddr string `json:"passive_listen_addr"` // 接收 Burp 上行流量的本地代理监听地址
	PushToBurpAPI     string `json:"push_to_burp_api"`    // 主动推送至 Burp 的 API 地址
	Enabled           bool   `json:"enabled"`
}

// applyDefaults 应用所有模块的出厂默认参数。
func (c *Config) applyDefaults() {
	c.HTTP = HTTPConfig{
		TimeoutSec:         15,
		DialTimeoutSec:     5,
		MaxIdleConns:       100,
		IdleConnTimeoutSec: 30,
		FollowRedirects:    true,
		MaxRedirects:       5,
		DefaultHeaders: map[string]string{
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
		},
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		VerifyTLS: false,
	}
	c.Scan = ScanConfig{
		MaxConcurrentTasks: 4,
		WorkersPerTask:     32,
		TaskTimeoutSec:     3600,
		RetryCount:         2,
		RetryBackoffMs:     500,
	}
	c.Discovery = DiscoveryConfig{
		HostDiscoveryMethod: "tcp-syn",
		PortScanMode:        "connect",
		PortScanTopPorts:    100,
		PortScanConcurrency: 256,
		PortScanTimeoutMs:   1500,
		OSFingerprint:       true,
		ServiceFingerprint:  true,
	}
	c.WAF = WAFConfig{
		Enabled:            false,
		EncodingMix:        true,
		ChunkTransfer:      false,
		RequestSmuggling:   false,
		ParamPollution:     true,
		ProtocolVariant:    true,
		ObfuscateIntensity: "medium",
		EncodingTypes:      []string{"url", "unicode", "html-entity", "base64"},
	}
	c.Proxy = ProxyConfig{Enabled: false, RotationMode: "off", TLSEncryption: true}
	c.WebVuln = WebVulnConfig{
		CrawlDepth: 3, CrawlMaxPages: 200, AutoFillForms: true, KeepSession: true,
		SQLi: true, XSS: true, CSRF: true, SSRF: true, FileUpload: true,
		CommandInjection: true, XXE: true, UnauthorizedAPI: true,
	}
	c.Brute = BruteConfig{SSH: true, FTP: true, SMB: true, RDP: true, WebForm: true, MaxThreadsPerTarget: 8, TimeoutSec: 10}
	c.Database = DatabaseConfig{MySQL: true, SQLServer: true, Redis: true, PostgreSQL: true, MongoDB: true}
	c.Container = ContainerConfig{Docker: true, Kubernetes: true}
	c.Compliance = ComplianceConfig{Standard: "cis", Linux: true, Windows: true}
	c.API = APIConfig{Enabled: true, TestUnauthorized: true, TestBOLA: true}
	c.Burp = BurpConfig{PassiveListenAddr: "127.0.0.1:17891", Enabled: false}
}
