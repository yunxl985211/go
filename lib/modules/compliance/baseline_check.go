// Package compliance 实现 GOSM 合规审计模块。
//
// baseline_check.go 实现基线检测引擎：执行系统与服务安全基线的批量合规检查。
// 同时定义本包统一的 BaselineChecker 接口与共享类型。
package compliance

import (
	"context"
	"time"
)

// BaselineSeverity 表示基线检查项的严重程度。
type BaselineSeverity int

const (
	// BaselineSeverityInfo 表示信息级。
	BaselineSeverityInfo BaselineSeverity = iota
	// BaselineSeverityLow 表示低危。
	BaselineSeverityLow
	// BaselineSeverityMedium 表示中危。
	BaselineSeverityMedium
	// BaselineSeverityHigh 表示高危。
	BaselineSeverityHigh
	// BaselineSeverityCritical 表示严重。
	BaselineSeverityCritical
)

// BaselineStatus 表示基线检查项的合规状态。
type BaselineStatus int

const (
	// BaselineStatusPass 表示合规通过。
	BaselineStatusPass BaselineStatus = iota
	// BaselineStatusFail 表示不合规。
	BaselineStatusFail
	// BaselineStatusNA 表示不适用当前目标。
	BaselineStatusNA
	// BaselineStatusError 表示检查过程出错。
	BaselineStatusError
)

// BaselinePlatform 表示基线适用的目标平台。
type BaselinePlatform int

const (
	// BaselinePlatformLinux 表示 Linux 系统基线。
	BaselinePlatformLinux BaselinePlatform = iota
	// BaselinePlatformWindows 表示 Windows 系统基线。
	BaselinePlatformWindows
	// BaselinePlatformUniversal 表示通用基线。
	BaselinePlatformUniversal
)

// BaselineItem 表示单个基线检查项与结果。
type BaselineItem struct {
	// ID 检查项编号（如 "L001"）。
	ID string
	// Category 检查分类（账户/服务/网络/审计/文件权限）。
	Category string
	// Severity 严重程度。
	Severity BaselineSeverity
	// Platform 适用平台。
	Platform BaselinePlatform
	// Title 检查项标题。
	Title string
	// Description 详细描述与风险说明。
	Description string
	// Remedy 修复建议。
	Remedy string
	// Status 合规状态。
	Status BaselineStatus
	// Evidence 检查证据。
	Evidence string
}

// BaselineChecker 是合规检查器的统一接口。
// 本包所有具体合规检查器（基线/CIS）均实现该接口。
type BaselineChecker interface {
	// Check 执行合规检查，返回检查项列表。
	Check(ctx context.Context) ([]BaselineItem, error)
	// Name 返回检查器名称。
	Name() string
}

// BaselineRule 表示一条基线检查规则。
type BaselineRule struct {
	// ID 规则编号。
	ID string
	// Platform 适用平台。
	Platform BaselinePlatform
	// Title 规则标题。
	Title string
	// Severity 严重程度。
	Severity BaselineSeverity
	// Check 检查函数。
	Check func(ctx context.Context, target string) (BaselineItem, error)
}

// BaselineCheckEngine 基线检测引擎，执行多类基线的批量合规检查。
type BaselineCheckEngine struct {
	// Target 目标主机（本地审计为空或 localhost）。
	Target string
	// Platform 目标平台（linux/windows）。
	Platform BaselinePlatform
	// Rules 基线检查规则列表。
	Rules []BaselineRule
	// Timeout 单条规则超时。
	Timeout time.Duration
	// Concurrency 并发规则数。
	Concurrency int
	// ctx 用于取消与超时控制。
	ctx context.Context
}

// NewBaselineCheckEngine 创建基线检测引擎实例。
func NewBaselineCheckEngine(target string, platform BaselinePlatform) *BaselineCheckEngine {
	// TODO: 初始化 BaselineCheckEngine，加载默认基线规则集
	return &BaselineCheckEngine{
		Target:      target,
		Platform:    platform,
		Timeout:     5 * time.Second,
		Concurrency: 10,
		ctx:         context.Background(),
	}
}

// Name 返回检查器名称 "baseline_check"。
func (e *BaselineCheckEngine) Name() string { return "baseline_check" }

// Check 执行基线合规检查，返回检查项列表。
// 实现 compliance.BaselineChecker 接口。
func (e *BaselineCheckEngine) Check(ctx context.Context) ([]BaselineItem, error) {
	// TODO: 过滤与 Platform 匹配的规则
	// TODO: 使用 ants 协程池并发执行规则 Check 函数
	// TODO: 汇总检查项结果返回
	_ = ctx
	return nil, nil
}

// RegisterRule 注册一条基线检查规则。
func (e *BaselineCheckEngine) RegisterRule(rule BaselineRule) {
	// TODO: 校验 rule.ID 非空，追加到 Rules
	if rule.ID == "" {
		return
	}
	e.Rules = append(e.Rules, rule)
}

// loadDefaultRules 加载内置默认基线规则集。
func (e *BaselineCheckEngine) loadDefaultRules() []BaselineRule {
	// TODO: 加载 Linux 账户/服务/网络/审计基线规则
	// TODO: 加载 Windows 账户/策略/服务基线规则
	return nil
}

// Summary 返回检查结果统计摘要（通过/未通过/不适用计数）。
func (e *BaselineCheckEngine) Summary(items []BaselineItem) (passed, failed, na int) {
	// TODO: 遍历 items 统计各状态计数
	for _, it := range items {
		switch it.Status {
		case BaselineStatusPass:
			passed++
		case BaselineStatusFail:
			failed++
		case BaselineStatusNA:
			na++
		}
	}
	return passed, failed, na
}

// WithContext 注入 context 用于取消与超时控制。
func (e *BaselineCheckEngine) WithContext(ctx context.Context) *BaselineCheckEngine {
	// TODO: 替换内部 ctx 并返回 e
	if ctx == nil {
		return e
	}
	e.ctx = ctx
	return e
}

