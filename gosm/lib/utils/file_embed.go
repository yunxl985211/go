// Package utils 提供通用工具函数：HTTP 客户端、编解码、字典、embed 资源加载等。
// file_embed.go 负责管理内嵌资源的访问入口。
package utils

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// 全局内嵌 FS，由 Init 设置
var (
	globalFS     embed.FS
	globalFSOnce sync.Once
	resources    *Resources
	resourcesMu  sync.RWMutex
)

// Init 设置全局内嵌文件系统（由 main 调用一次）
func Init(fs embed.FS) {
	globalFSOnce.Do(func() {
		globalFS = fs
	})
}

// GetFS 返回全局内嵌 FS
func GetFS() embed.FS {
	return globalFS
}

// Resources 缓存解析后的资源
type Resources struct {
	HTTPFingerprints    []HTTPFingerprint
	WebFingerprints     []WebFingerprint
	VulnFingerprints    *VulnFingerprintDB
	UserAgents          []string
	DefaultUsers        []string
	DefaultPasswords    []string
	LinuxBaseline       *ComplianceBaseline
	WindowsBaseline     *ComplianceBaseline
	ScanTemplates       map[string]*ScanTemplate
	POCFiles            map[string][]byte // path -> raw content
}

// HTTPFingerprint HTTP 服务指纹
type HTTPFingerprint struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Type    string `json:"type"`
}

// WebFingerprint Web 应用指纹
type WebFingerprint struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Type    string `json:"type"`
}

// VulnFingerprintDB 漏洞指纹库
type VulnFingerprintDB struct {
	Fingerprints []VulnFingerprint `json:"fingerprints"`
}

// VulnFingerprint 漏洞指纹
type VulnFingerprint struct {
	VulnID      string                 `json:"vulnID"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Match       map[string]interface{} `json:"matchConditions"`
}

// ComplianceBaseline 合规基线
type ComplianceBaseline struct {
	Platform string           `json:"platform"`
	Version  string           `json:"version"`
	Rules    []ComplianceRule `json:"rules"`
}

// ComplianceRule 合规规则
type ComplianceRule struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	Severity     string `json:"severity"`
	CheckCommand string `json:"checkCommand"`
	Remediation  string `json:"remediation"`
}

// ScanTemplate 扫描模板
type ScanTemplate struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Options     map[string]any     `json:"options"`
	Ports       any                `json:"ports"`
	Steps       []ScanTemplateStep `json:"steps"`
}

// ScanTemplateStep 扫描步骤
type ScanTemplateStep struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// LoadAllResources 一次性加载所有内嵌资源到内存缓存
func LoadAllResources() error {
	resourcesMu.Lock()
	defer resourcesMu.Unlock()

	r := &Resources{
		ScanTemplates: make(map[string]*ScanTemplate),
		POCFiles:      make(map[string][]byte),
	}

	// 加载 HTTP 指纹
	if data, err := LoadEmbedFile(globalFS, "data/http.JSON"); err == nil {
		if err := json.Unmarshal(data, &r.HTTPFingerprints); err != nil {
			return fmt.Errorf("parse http.JSON: %w", err)
		}
	}

	// 加载 Web 指纹
	if data, err := LoadEmbedFile(globalFS, "data/web_fingerprints.json"); err == nil {
		if err := json.Unmarshal(data, &r.WebFingerprints); err != nil {
			return fmt.Errorf("parse web_fingerprints.json: %w", err)
		}
	}

	// 加载漏洞指纹
	if data, err := LoadEmbedFile(globalFS, "data/vuln_fingerprints.json"); err == nil {
		r.VulnFingerprints = &VulnFingerprintDB{}
		if err := json.Unmarshal(data, r.VulnFingerprints); err != nil {
			return fmt.Errorf("parse vuln_fingerprints.json: %w", err)
		}
	}

	// 加载 User-Agent
	if lines, err := LoadEmbedLines(globalFS, "data/user-agent.txt"); err == nil {
		r.UserAgents = lines
	}

	// 加载默认字典
	if lines, err := LoadEmbedLines(globalFS, "data/default_dicts/user.txt"); err == nil {
		r.DefaultUsers = lines
	}
	if lines, err := LoadEmbedLines(globalFS, "data/default_dicts/password.txt"); err == nil {
		r.DefaultPasswords = lines
	}

	// 加载合规基线
	if data, err := LoadEmbedFile(globalFS, "data/compliance/cis_benchmark_linux.json"); err == nil {
		r.LinuxBaseline = &ComplianceBaseline{}
		if err := json.Unmarshal(data, r.LinuxBaseline); err != nil {
			return fmt.Errorf("parse cis_benchmark_linux.json: %w", err)
		}
	}
	if data, err := LoadEmbedFile(globalFS, "data/compliance/level2_baseline_windows.json"); err == nil {
		r.WindowsBaseline = &ComplianceBaseline{}
		if err := json.Unmarshal(data, r.WindowsBaseline); err != nil {
			return fmt.Errorf("parse level2_baseline_windows.json: %w", err)
		}
	}

	// 加载扫描模板
	for _, name := range []string{"quick_scan", "full_scan", "web_deep"} {
		path := "data/scan_templates/" + name + ".json"
		if data, err := LoadEmbedFile(globalFS, path); err == nil {
			t := &ScanTemplate{}
			if err := json.Unmarshal(data, t); err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
			r.ScanTemplates[name] = t
		}
	}

	// 加载所有 POC 文件
	pocPaths := []string{
		"data/poc/CVE-2025-55182.yaml",
		"data/poc/poc/CVE-2012-2122.yaml",
		"data/poc/cve/CVE-2010-2861.yaml",
		"data/poc/json/CVE-2025-0054.json",
		"data/poc/yaml/CVE-2024-0012.yaml",
	}
	for _, p := range pocPaths {
		if data, err := LoadEmbedFile(globalFS, p); err == nil {
			r.POCFiles[p] = data
		}
	}

	resources = r
	return nil
}

// GetResources 返回缓存的资源（只读，调用方不应修改）
func GetResources() *Resources {
	resourcesMu.RLock()
	defer resourcesMu.RUnlock()
	return resources
}

// LoadEmbedFile 从 embed FS 读取整个文件
func LoadEmbedFile(fs embed.FS, path string) ([]byte, error) {
	return fs.ReadFile(path)
}

// LoadEmbedLines 从 embed FS 按行读取文件，自动去空白行
func LoadEmbedLines(fs embed.FS, path string) ([]string, error) {
	data, err := fs.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// LoadYAML 从 embed FS 加载并解析 YAML
func LoadYAML(fs embed.FS, path string, out interface{}) error {
	data, err := fs.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, out)
}

// LoadJSON 从 embed FS 加载并解析 JSON
func LoadJSON(fs embed.FS, path string, out interface{}) error {
	data, err := fs.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}
