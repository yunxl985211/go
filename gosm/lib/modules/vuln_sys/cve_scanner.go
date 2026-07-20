// Package vuln_sys 系统漏洞扫描：CVE 匹配、补丁检查、配置审计。
//
// cve_scanner.go 基于服务版本与内嵌 CVE 数据库匹配，输出可能存在的漏洞。
package vuln_sys

import (
	"strings"

	"gosm/lib/core"
)

// CVEDatabase 内嵌的 CVE 数据库（简化版）
type CVEDatabase struct {
	Entries []CVEEntry
}

// CVEEntry CVE 条目
type CVEEntry struct {
	CVE         string   `json:"cve"`
	Product     string   `json:"product"`
	MinVersion  string   `json:"minVersion"`
	MaxVersion  string   `json:"maxVersion"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	References  []string `json:"references"`
}

// DefaultCVEDB 默认 CVE 数据库（示例条目）
var DefaultCVEDB = &CVEDatabase{
	Entries: []CVEEntry{
		{
			CVE: "CVE-2021-44228", Product: "Apache Log4j2",
			MinVersion: "2.0.0", MaxVersion: "2.14.1",
			Severity: "critical",
			Description: "Log4j JNDI 注入远程代码执行（Log4Shell）",
			References: []string{"https://logging.apache.org/log4j/2.x/security.html"},
		},
		{
			CVE: "CVE-2017-5638", Product: "Apache Struts2",
			MinVersion: "2.3.5", MaxVersion: "2.5.10",
			Severity: "critical",
			Description: "Struts2 S2-045 远程代码执行",
		},
		{
			CVE: "CVE-2017-12617", Product: "Apache Tomcat",
			MinVersion: "9.0.0", MaxVersion: "9.0.0.M1",
			Severity: "high",
			Description: "Tomcat PUT 方法任意 JSP 文件上传",
		},
		{
			CVE: "CVE-2020-14882", Product: "Oracle WebLogic",
			MinVersion: "10.3.6", MaxVersion: "14.1.1",
			Severity: "critical",
			Description: "WebLogic 未授权远程代码执行",
		},
		{
			CVE: "CVE-2019-0708", Product: "Microsoft RDP",
			MinVersion: "", MaxVersion: "",
			Severity: "critical",
			Description: "BlueKeep RDP 远程代码执行",
		},
		{
			CVE: "CVE-2014-6271", Product: "GNU Bash",
			MinVersion: "1.0", MaxVersion: "4.3",
			Severity: "high",
			Description: "Bash Shellshock 远程命令执行",
		},
		{
			CVE: "CVE-2021-26155", Product: "Apache ActiveMQ",
			MinVersion: "5.0", MaxVersion: "5.15.14",
			Severity: "high",
			Description: "ActiveMQ XSS",
		},
	},
}

// MatchCVE 根据产品与版本匹配 CVE
func (db *CVEDatabase) MatchCVE(product, version string) []CVEEntry {
	var matches []CVEEntry
	productLower := strings.ToLower(product)
	for _, e := range db.Entries {
		if strings.Contains(productLower, strings.ToLower(e.Product)) {
			if e.MinVersion == "" || version == "" || compareVersion(version, e.MinVersion) >= 0 {
				if e.MaxVersion == "" || compareVersion(version, e.MaxVersion) <= 0 {
					matches = append(matches, e)
				}
			}
		}
	}
	return matches
}

// CVEScanner CVE 扫描器
type CVEScanner struct {
	db *CVEDatabase
}

// NewCVEScanner 创建扫描器
func NewCVEScanner() *CVEScanner {
	return &CVEScanner{db: DefaultCVEDB}
}

// ScanService 扫描单个服务
func (s *CVEScanner) ScanService(product, version string) []core.Vulnerability {
	entries := s.db.MatchCVE(product, version)
	var vulns []core.Vulnerability
	for _, e := range entries {
		vulns = append(vulns, core.Vulnerability{
			Name:        e.CVE,
			Severity:    e.Severity,
			Category:    "CVE",
			Description: e.Description,
			CVE:         e.CVE,
			References:  e.References,
			Target:      product + "/" + version,
		})
	}
	return vulns
}

// compareVersion 比较版本号（简化实现）
// 返回 -1/0/1
func compareVersion(v1, v2 string) int {
	parts1 := strings.Split(v1, ".")
	parts2 := strings.Split(v2, ".")
	maxLen := len(parts1)
	if len(parts2) > maxLen {
		maxLen = len(parts2)
	}
	for i := 0; i < maxLen; i++ {
		var p1, p2 string
		if i < len(parts1) {
			p1 = parts1[i]
		}
		if i < len(parts2) {
			p2 = parts2[i]
		}
		// 提取数字部分
		n1 := extractDigits(p1)
		n2 := extractDigits(p2)
		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}
	return 0
}

func extractDigits(s string) int {
	var num int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			num = num*10 + int(c-'0')
		} else {
			break
		}
	}
	return num
}
