package config

import "time"

// Default 返回出厂默认配置
func Default() *Config {
	return &Config{
		HTTP: HTTPConfig{
			ListenAddr:      "127.0.0.1:8765",
			DefaultTimeout:  10 * time.Second,
			MaxIdleConns:    200,
			MaxConnsPerHost: 20,
			TLSInsecure:     true,
			FollowRedirects: 5,
			UserAgents:      defaultUserAgents(),
		},
		Scan: ScanConfig{
			Concurrency:    50,
			TaskQueueSize:  500,
			Retry:          1,
			Timeout:        10 * time.Second,
			MaxTargets:     10000,
			ExcludePrivate: false,
		},
		Passive: PassiveConfig{
			Enable:      true,
			ProxyAddr:   "127.0.0.1:8766",
			MirrorAddr:  "127.0.0.1:8767",
			MaxBodySize: 1024 * 1024 * 4, // 4MB
			EnableTLS:   true,
		},
		WAF: WAFConfig{
			Enable:         false,
			Strategies:     []string{"encoding", "chunked", "hpp", "protocol"},
			EncodingDepth:  2,
			ChunkSize:      8,
			MaxPayloadSize: 8192,
			AutoDetect:     true,
		},
		Proxy: ProxyConfig{
			RotateBy:    "request",
			RotateEvery: 100,
		},
		Burp: BurpConfig{
			Enable:     false,
			APIBase:    "http://127.0.0.1:1337",
			ListenAddr: "127.0.0.1:8768",
			AutoPush:   false,
			PushOnFind: true,
		},
		Modules: ModulesConfig{
			Discovery:  ModuleSwitch{Enable: true, Intensity: "normal"},
			VulnSys:    ModuleSwitch{Enable: true, Intensity: "normal"},
			VulnWeb:    ModuleSwitch{Enable: true, Intensity: "normal"},
			Brute:      ModuleSwitch{Enable: true, Intensity: "low"},
			Database:   ModuleSwitch{Enable: true, Intensity: "normal"},
			Container:  ModuleSwitch{Enable: true, Intensity: "normal"},
			Compliance: ModuleSwitch{Enable: true, Intensity: "normal"},
		},
		Plugins: PluginsConfig{
			EnableYAML:   true,
			EnableJSON:   true,
			EnableNASL:   false,
			EnablePython: false,
		},
		Report: ReportConfig{
			DefaultFormat:      "html",
			Formats:            []string{"html", "pdf", "excel", "word"},
			Template:           "default",
			IncludeEvidence:    true,
			IncludeRemediation: true,
		},
		LogLevel: "info",
	}
}

// defaultUserAgents 默认 UA 池
func defaultUserAgents() []string {
	return []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (compatible; GosmScanner/1.0; +https://gosm.local/bot)",
		"python-requests/2.31.0",
		"curl/8.4.0",
	}
}
