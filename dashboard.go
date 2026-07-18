// dashboard.go 仪表盘界面逻辑：处理仪表盘页面数据请求，
// 聚合统计扫描概览、漏洞分布、风险趋势。
//
// 本文件为前端仪表盘页面提供数据聚合能力，输出扫描任务总数、漏洞分级统计、
// 随时间变化的风险趋势等指标，是首页概览展示的数据源。
package main

// DashboardData 表示仪表盘概览数据。
type DashboardData struct {
	// TotalTasks 扫描任务总数。
	TotalTasks int `json:"totalTasks"`
	// TotalAssets 资产总数。
	TotalAssets int `json:"totalAssets"`
	// TotalVulns 漏洞总数。
	TotalVulns int `json:"totalVulns"`
	// HighRiskVulns 高危漏洞数量。
	HighRiskVulns int `json:"highRiskVulns"`
	// RunningTasks 正在运行的扫描任务数。
	RunningTasks int `json:"runningTasks"`
}

// RiskTrendPoint 表示风险趋势上的单个数据点。
type RiskTrendPoint struct {
	// Date 日期，格式 YYYY-MM-DD。
	Date string `json:"date"`
	// VulnCount 当日新增漏洞数。
	VulnCount int `json:"vulnCount"`
	// HighRiskCount 当日新增高危漏洞数。
	HighRiskCount int `json:"highRiskCount"`
}

// DashboardHandler 处理仪表盘页面相关数据请求。
//
// 骨架阶段返回零值数据，后续将对接 controller 层进行真实聚合。
type DashboardHandler struct{}

// NewDashboardHandler 创建一个新的 DashboardHandler 实例。
func NewDashboardHandler() *DashboardHandler {
	return &DashboardHandler{}
}

// GetOverview 返回仪表盘概览数据。
func (h *DashboardHandler) GetOverview() (DashboardData, error) {
	return DashboardData{}, nil
}

// GetVulnDistribution 返回按级别的漏洞分布统计。
//
// 返回的 map 键为漏洞级别（high/medium/low/info），值为对应数量。
func (h *DashboardHandler) GetVulnDistribution() (map[string]int, error) {
	return map[string]int{
		"high":   0,
		"medium": 0,
		"low":    0,
		"info":   0,
	}, nil
}

// GetRiskTrend 返回最近指定天数的风险趋势数据点。
//
// 参数 days 表示回溯天数，按时间正序返回。
func (h *DashboardHandler) GetRiskTrend(days int) ([]RiskTrendPoint, error) {
	if days <= 0 {
		return nil, nil
	}
	return make([]RiskTrendPoint, 0, days), nil
}
