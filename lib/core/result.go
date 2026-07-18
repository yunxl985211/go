// Package core 文件 result.go：扫描结果统一模型。
//
// 主要职责：
//   - 标准化漏洞结果结构
//   - 聚合去重、风险分级
//   - 结果实时推送
package core

// RiskLevel 表示漏洞风险等级。
type RiskLevel int

const (
	// RiskInfo 信息级。
	RiskInfo RiskLevel = iota
	// RiskLow 低危。
	RiskLow
	// RiskMedium 中危。
	RiskMedium
	// RiskHigh 高危。
	RiskHigh
	// RiskCritical 严重。
	RiskCritical
)

// VulnResult 标准化漏洞结果结构。
type VulnResult struct {
	ID          string
	Title       string
	Risk        RiskLevel
	Target      string
	Payload     string
	Description string
	Evidence    string
}

// ResultAggregator 漏洞结果聚合器，负责去重与风险分级。
type ResultAggregator struct {
	results []VulnResult
}

// NewResultAggregator 构造一个新的结果聚合器实例。
func NewResultAggregator() *ResultAggregator {
	return &ResultAggregator{
		results: make([]VulnResult, 0),
	}
}

// Add 添加一条漏洞结果到聚合器。
func (a *ResultAggregator) Add(r VulnResult) {
	a.results = append(a.results, r)
}

// Deduplicate 对已收集的结果去重并返回，stub 实现。
func (a *ResultAggregator) Deduplicate() []VulnResult {
	return a.results
}

// GradeRisk 对单条漏洞结果进行风险分级，stub 实现。
func (a *ResultAggregator) GradeRisk(r VulnResult) RiskLevel {
	return r.Risk
}
