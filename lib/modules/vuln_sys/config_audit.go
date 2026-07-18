// Package vuln_sys 实现 GOSM 系统级漏洞扫描模块。
//
// config_audit.go 实现系统配置审计：检查系统权限、服务配置、安全策略等配置风险点。
package vuln_sys

import (
	"context"
	"time"
)

// AuditSeverity 表示审计项的严重程度。
type AuditSeverity int

const (
	// AuditSeverityInfo 表示提示级配置项。
	AuditSeverityInfo AuditSeverity = iota
	// AuditSeverityLow 表示低危配置项。
	AuditSeverityLow
	// AuditSeverityMedium 表示中危配置项。
	AuditSeverityMedium
	// AuditSeverityHigh 表示高危配置项。
	AuditSeverityHigh
)

// AuditCategory 表示审计项分类。
type AuditCategory int

const (
	// AuditCategoryPermission 表示权限相关配置（文件权限、用户组、SUID 等）。
	AuditCategoryPermission AuditCategory = iota
	// AuditCategoryService 表示服务配置（监听地址、允许的客户端等）。
	AuditCategoryService
	// AuditCategoryPolicy 表示安全策略（密码策略、登录策略、审计策略）。
	AuditCategoryPolicy
	// AuditCategoryNetwork 表示网络配置（防火墙、转发、SNMP 等）。
	AuditCategoryNetwork
)

// AuditItem 表示单个审计项与检查结果。
type AuditItem struct {
	// ID 审计项唯一编号。
	ID string
	// Category 审计分类。
	Category AuditCategory
	// Severity 严重程度。
	Severity AuditSeverity
	// Title 审计项标题。
	Title string
	// Description 详细描述与风险说明。
	Description string
	// Remedy 修复建议。
	Remedy string
	// Passed 是否通过审计（true 表示合规，false 表示存在配置风险）。
	Passed bool
	// Evidence 检查证据（命令输出、配置文件内容等）。
	Evidence string
}

// AuditRule 表示一条审计规则，定义如何检查配置项。
type AuditRule struct {
	// ID 规则编号。
	ID string
	// Category 规则分类。
	Category AuditCategory
	// Platform 适用平台（linux/windows/universal）。
	Platform string
	// Check 检查函数。
	Check func(ctx context.Context, target string) (AuditItem, error)
}

// ConfigAuditor 系统配置审计器，执行多类配置项的批量审计。
type ConfigAuditor struct {
	// Target 目标主机（本地审计时为空或 localhost）。
	Target string
	// Platform 目标平台（linux/windows）。
	Platform string
	// Rules 审计规则列表。
	Rules []AuditRule
	// Timeout 单条规则超时。
	Timeout time.Duration
	// Concurrency 并发规则数。
	Concurrency int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewConfigAuditor 创建系统配置审计器实例。
func NewConfigAuditor(target, platform string) *ConfigAuditor {
	// TODO: 初始化 ConfigAuditor，加载默认审计规则集
	return &ConfigAuditor{
		Target:      target,
		Platform:    platform,
		Timeout:     5 * time.Second,
		Concurrency: 10,
		ctx:         context.Background(),
	}
}

// Audit 执行系统配置审计，返回全部审计项结果。
func (a *ConfigAuditor) Audit() ([]AuditItem, error) {
	// TODO: 过滤与 Platform 匹配的规则
	// TODO: 使用 ants 协程池并发执行规则 Check 函数
	// TODO: 汇总审计项结果返回
	return nil, nil
}

// RegisterRule 注册一条审计规则。
func (a *ConfigAuditor) RegisterRule(rule AuditRule) {
	// TODO: 校验 rule 与 rule.ID 非空，追加到 Rules
	if rule.ID == "" {
		return
	}
	a.Rules = append(a.Rules, rule)
}

// loadDefaultRules 加载内置默认审计规则集（Linux/Windows 通用配置项）。
func (a *ConfigAuditor) loadDefaultRules() []AuditRule {
	// TODO: 加载权限、服务、策略、网络四类默认规则
	// TODO: Linux 类规则：/etc/passwd 权限、SSH 配置、sudo 配置等
	// TODO: Windows 类规则：注册表项、本地安全策略、服务权限等
	return nil
}

// WithContext 注入 context 用于取消与超时控制。
func (a *ConfigAuditor) WithContext(ctx context.Context) *ConfigAuditor {
	// TODO: 替换内部 ctx 并返回 a
	if ctx == nil {
		return a
	}
	a.ctx = ctx
	return a
}

