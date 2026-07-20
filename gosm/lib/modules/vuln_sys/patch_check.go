// Package vuln_sys: patch_check.go 补丁检查。
// 通过远程查询补丁编号（Windows KB）、包版本（Linux）判断缺失的安全更新。
package vuln_sys

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gosm/lib/core"
)

// PatchInfo 补丁信息
type PatchInfo struct {
	Product    string
	Version    string
	PatchID    string // KB 号或包名
	Severity   string
	CVE        string
	Installed  bool
}

// PatchChecker 补丁检查器
type PatchChecker struct {
	timeout time.Duration
}

// NewPatchChecker 创建补丁检查器
func NewPatchChecker() *PatchChecker {
	return &PatchChecker{timeout: 10 * time.Second}
}

// KnownPatches 已知重要补丁列表
var KnownPatches = []PatchInfo{
	{Product: "Windows Server 2008", PatchID: "KB4489885", CVE: "CVE-2019-0708", Severity: "critical"},
	{Product: "Windows Server 2012", PatchID: "KB4499175", CVE: "CVE-2019-0708", Severity: "critical"},
	{Product: "Windows Server 2016", PatchID: "KB4499462", CVE: "CVE-2019-0708", Severity: "critical"},
	{Product: "Windows 10", PatchID: "KB4515384", CVE: "CVE-2019-0719", Severity: "high"},
	{Product: "OpenSSL", Version: "1.0.1", PatchID: "1.0.1g", CVE: "CVE-2014-0160", Severity: "high"},
	{Product: "OpenSSL", Version: "1.1.0", PatchID: "1.1.0h", CVE: "CVE-2018-0732", Severity: "medium"},
	{Product: "Apache httpd", Version: "2.4.49", PatchID: "2.4.51", CVE: "CVE-2021-41773", Severity: "critical"},
	{Product: "Apache httpd", Version: "2.4.50", PatchID: "2.4.51", CVE: "CVE-2021-42013", Severity: "critical"},
	{Product: "nginx", Version: "1.16.0", PatchID: "1.16.1", CVE: "CVE-2019-9511", Severity: "high"},
	{Product: "OpenSSH", Version: "7.2", PatchID: "7.6", CVE: "CVE-2018-15473", Severity: "medium"},
}

// Check 检查目标缺失的补丁
func (p *PatchChecker) Check(ctx context.Context, product, version string) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, patch := range KnownPatches {
		if !strings.EqualFold(patch.Product, product) {
			continue
		}
		if patch.Version != "" && patch.Version != version {
			continue
		}
		vulns = append(vulns, core.Vulnerability{
			Name:        fmt.Sprintf("Missing Patch %s", patch.PatchID),
			Severity:    patch.Severity,
			Category:    "patch",
			Description: fmt.Sprintf("%s 应安装补丁 %s 以修复 %s", product, patch.PatchID, patch.CVE),
			CVE:         patch.CVE,
			Remediation: fmt.Sprintf("安装 %s %s", product, patch.PatchID),
			Target:      product + "/" + version,
		})
	}
	return vulns
}

// CheckWindowsKB 检查 Windows KB 补丁（模拟，需远程查询）
func (p *PatchChecker) CheckWindowsKB(ctx context.Context, host string, kbList []string) []core.Vulnerability {
	var vulns []core.Vulnerability
	installed := make(map[string]bool)
	for _, kb := range kbList {
		installed[strings.ToUpper(kb)] = true
	}
	for _, patch := range KnownPatches {
		if !strings.Contains(patch.Product, "Windows") {
			continue
		}
		if installed[strings.ToUpper(patch.PatchID)] {
			continue
		}
		vulns = append(vulns, core.Vulnerability{
			Name:        fmt.Sprintf("Missing %s", patch.PatchID),
			Severity:    patch.Severity,
			Category:    "patch",
			Description: fmt.Sprintf("Windows 主机 %s 缺失补丁 %s (%s)", host, patch.PatchID, patch.CVE),
			CVE:         patch.CVE,
			Remediation: fmt.Sprintf("安装 %s", patch.PatchID),
			Target:      host,
		})
	}
	return vulns
}

// CheckLinuxPackage 检查 Linux 包版本
func (p *PatchChecker) CheckLinuxPackage(ctx context.Context, host, pkgName, installedVersion string) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, patch := range KnownPatches {
		if !strings.EqualFold(patch.Product, pkgName) {
			continue
		}
		// 检查安装版本是否低于补丁版本
		if compareVersion(installedVersion, patch.PatchID) < 0 {
			vulns = append(vulns, core.Vulnerability{
				Name:        fmt.Sprintf("Outdated %s", pkgName),
				Severity:    patch.Severity,
				Category:    "patch",
				Description: fmt.Sprintf("%s 版本 %s 低于修复版本 %s (%s)",
					pkgName, installedVersion, patch.PatchID, patch.CVE),
				CVE:         patch.CVE,
				Remediation: fmt.Sprintf("升级 %s 至 %s 或更高", pkgName, patch.PatchID),
				Target:      host,
			})
		}
	}
	return vulns
}
