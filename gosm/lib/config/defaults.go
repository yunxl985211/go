// Package config: defaults.go 所有默认常量和阈值定义。
package config

import "time"

// 默认扫描端口
var DefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
	465, 514, 587, 631, 873, 990, 993, 995, 1080, 1433, 1521,
	2049, 2181, 2375, 2376, 3000, 3306, 3389, 3690, 4443, 5000,
	5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 7002, 8000,
	8080, 8081, 8088, 8089, 8443, 8888, 9000, 9090, 9200, 9300,
	10000, 10250, 11211, 15672, 27017, 28017, 50070,
}

// 默认配置常量
const (
	DefaultTimeout         = 10 * time.Second
	DefaultPortTimeout     = 5 * time.Second
	DefaultHostTimeout     = 30 * time.Second
	DefaultConcurrency     = 50
	DefaultMaxConns        = 50
	DefaultMaxRedirects    = 5
	DefaultCrawlDepth      = 3
	DefaultCrawlMaxPages   = 100
	DefaultBruteTimeout    = 5 * time.Second
	DefaultBruteMaxAttempt = 100
	DefaultProxyListen     = "127.0.0.1:8080"
	DefaultScanTemplate    = "quick_scan"

	// 结果存储上限
	DefaultResultCapacity = 1000

	// 日志缓冲区大小
	DefaultLogCapacity = 10000

	// 版本号
	Version = "1.0.0"
)

// SeverityLevels 严重等级顺序
var SeverityLevels = []string{"critical", "high", "medium", "low", "info"}

// DefaultConfig 返回默认配置
func DefaultConfig() *Config {
	return &Config{
		HTTP: HTTPConfig{
			Timeout:         DefaultTimeout,
			MaxConns:        DefaultMaxConns,
			UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) gosm/1.0",
			FollowRedirects: true,
			MaxRedirects:    DefaultMaxRedirects,
		},
		Scan: ScanConfig{
			Concurrency:   DefaultConcurrency,
			PortTimeout:   DefaultPortTimeout,
			HostTimeout:   DefaultHostTimeout,
			DefaultPorts:  DefaultPorts,
			EnableSYN:     false,
			EnableCrawl:   true,
			CrawlDepth:    DefaultCrawlDepth,
			CrawlMaxPages: DefaultCrawlMaxPages,
		},
		WAF: WAFConfig{
			DetectEnabled: true,
			BypassEnabled: false,
			BypassMethods: []string{"encoding", "fragmentation", "smuggling"},
			MaxRetries:    3,
		},
		Brute: BruteConfig{
			Concurrency:   20,
			Timeout:       DefaultBruteTimeout,
			MaxAttempts:   DefaultBruteMaxAttempt,
			StopOnSuccess: true,
		},
		Proxy: ProxyConfig{
			Enabled: false,
			Listen:  DefaultProxyListen,
		},
		API: APIConfig{
			Listen: "127.0.0.1:0",
			CORS:   true,
			Auth:   false,
		},
		Database: DatabaseConfig{
			CheckMySQL:    true,
			CheckMSSQL:    true,
			CheckRedis:    true,
			CheckMongo:    true,
			CheckPostgres: true,
		},
	}
}
