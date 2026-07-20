// Package vuln_sys: config_audit.go 配置审计。
// 检查目标系统配置（注册表键值、配置文件权限等），依托合规基线规则。
package vuln_sys

import (
	"context"
	"fmt"
	"strings"

	"gosm/lib/core"
	"gosm/lib/utils"
)

// ConfigAuditor 配置审计器
type ConfigAuditor struct{}

// NewConfigAuditor 创建审计器
func NewConfigAuditor() *ConfigAuditor {
	return &ConfigAuditor{}
}

// AuditResult 审计结果
type AuditResult struct {
	RuleID     string
	Title      string
	Severity   string
	Compliant  bool
	Detail     string
	Remediation string
}

// AuditLinux 执行 Linux 配置审计（基于内嵌 CIS 基线）
// 注意：实际命令执行需要 SSH 凭证或本地访问，本函数仅返回规则列表供前端展示
func (a *ConfigAuditor) AuditLinux(ctx context.Context) ([]AuditResult, error) {
	res := utils.GetResources()
	if res == nil || res.LinuxBaseline == nil {
		return nil, fmt.Errorf("linux baseline not loaded")
	}
	results := make([]AuditResult, 0, len(res.LinuxBaseline.Rules))
	for _, rule := range res.LinuxBaseline.Rules {
		results = append(results, AuditResult{
			RuleID:      rule.ID,
			Title:       rule.Title,
			Severity:    rule.Severity,
			Compliant:   false, // 默认未审计
			Detail:      rule.Description,
			Remediation: rule.Remediation,
		})
	}
	return results, nil
}

// AuditWindows 执行 Windows 配置审计
func (a *ConfigAuditor) AuditWindows(ctx context.Context) ([]AuditResult, error) {
	res := utils.GetResources()
	if res == nil || res.WindowsBaseline == nil {
		return nil, fmt.Errorf("windows baseline not loaded")
	}
	results := make([]AuditResult, 0, len(res.WindowsBaseline.Rules))
	for _, rule := range res.WindowsBaseline.Rules {
		results = append(results, AuditResult{
			RuleID:      rule.ID,
			Title:       rule.Title,
			Severity:    rule.Severity,
			Compliant:   false,
			Detail:      rule.Description,
			Remediation: rule.Remediation,
		})
	}
	return results, nil
}

// AuditByCommand 模拟通过命令执行审计（实际需 SSH/远程访问）
func (a *ConfigAuditor) AuditByCommand(ctx context.Context, ruleID, command string) AuditResult {
	result := AuditResult{
		RuleID:    ruleID,
		Compliant: false,
		Detail:    "命令执行需要远程访问目标系统",
	}
	// 模拟审计结果（实际实现需 SSH/WinRM）
	if strings.Contains(command, "PermitRootLogin") {
		result.Title = "SSH Root Login"
		result.Severity = "critical"
		result.Compliant = false
		result.Remediation = "设置 PermitRootLogin no"
	}
	return result
}

// ToVulnerability 将审计结果转为漏洞对象
func (r AuditResult) ToVulnerability(target string) core.Vulnerability {
	severity := r.Severity
	if severity == "" {
		severity = "medium"
	}
	return core.Vulnerability{
		Name:        r.Title,
		Severity:    severity,
		Category:    "config-audit",
		Description: r.Detail,
		Evidence:    fmt.Sprintf("rule=%s compliant=%v", r.RuleID, r.Compliant),
		Remediation: r.Remediation,
		Target:      target,
	}
}

// ResultsToVulnerabilities 批量转换
func ResultsToVulnerabilities(results []AuditResult, target string) []core.Vulnerability {
	var vulns []core.Vulnerability
	for _, r := range results {
		if !r.Compliant {
			vulns = append(vulns, r.ToVulnerability(target))
		}
	}
	return vulns
}
