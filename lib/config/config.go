// Package config 是 GOSM 全局配置管理模块。
//
// 主要职责：
//   - 提供全局配置总入口 Load，加载并校验各扫描模块配置
//   - 聚合 HTTP、SQL、XSS、SSRF、CSRF、文件上传、XXE、RCE、登录未授权、
//     WAF 绕过、API 安全、UA 管理等子配置
//   - 提供默认配置、用户自定义配置内存存储与配置合并能力
//
// 为避免循环依赖，本包仅依赖 Go 标准库，不依赖 controller、core、utils 等业务包。
package config

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config 是 GOSM 全局配置总入口结构体，聚合各扫描模块与运行时子配置。
type Config struct {
	LogLevel  string          `json:"log_level"`  // 日志级别：debug | info | warn | error
	HTTP      HTTPConfig      `json:"http"`       // HTTP 扫描配置
	SQL       SQLConfig       `json:"sql"`        // SQL 注入检测配置
	XSS       XSSConfig       `json:"xss"`        // XSS 检测配置
	SSRF      SSRFConfig      `json:"ssrf"`       // SSRF 检测配置
	CSRF      CSRFConfig      `json:"csrf"`       // CSRF 检测配置
	Upload    UploadConfig    `json:"upload"`     // 文件上传检测配置
	XXE       XXEConfig       `json:"xxe"`        // XXE 检测配置
	RCE       RCEConfig       `json:"rce"`        // 命令/代码注入检测配置
	Login     LoginConfig     `json:"login"`      // 未授权检测配置
	WAF       WAFConfig       `json:"waf"`        // WAF 绕过全局配置
	API       APIConfig       `json:"api"`        // API 安全配置
	UserAgent UserAgentConfig `json:"user_agent"` // UA 配置管理
	Scan      ScanConfig      `json:"scan"`       // 扫描全局参数
}

// ScanConfig 是扫描全局运行参数配置。
type ScanConfig struct {
	Concurrency    int `json:"concurrency"`     // 最大并发协程数
	TimeoutSeconds int `json:"timeout_seconds"` // 单请求超时秒数
	MaxRetry       int `json:"max_retry"`       // 失败重试次数
	MaxRedirects   int `json:"max_redirects"`   // 最大重定向跟随次数
}

// Load 从指定路径加载配置文件并返回配置实例。
// configPath 为空时返回出厂默认配置。
func Load(configPath string) (*Config, error) {
	cfg := DefaultConfig()
	if configPath == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate 校验配置项合法性与必填项，返回首个不合法错误。
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("配置为空")
	}
	if c.Scan.Concurrency <= 0 {
		return fmt.Errorf("scan.concurrency 必须大于 0")
	}
	if c.Scan.TimeoutSeconds <= 0 {
		return fmt.Errorf("scan.timeout_seconds 必须大于 0")
	}
	return nil
}

// Merge 将 other 配置合并到当前配置，非零值字段覆盖当前值。
func (c *Config) Merge(other *Config) {
	if other == nil {
		return
	}
	if other.LogLevel != "" {
		c.LogLevel = other.LogLevel
	}
	if other.Scan.Concurrency > 0 {
		c.Scan = other.Scan
	}
}
