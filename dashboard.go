// Package main 提供仪表盘界面逻辑。
// 处理仪表盘页面数据请求，聚合统计扫描概览、漏洞分布、风险趋势等数据。
package main

import (
	"net/http"
)

// dashboardOverview 仪表盘概览数据结构。
type dashboardOverview struct {
	TaskTotal      int            `json:"taskTotal"`      // 任务总数
	TaskRunning    int            `json:"taskRunning"`    // 进行中任务数
	AssetTotal     int            `json:"assetTotal"`     // 资产总数
	VulnTotal      int            `json:"vulnTotal"`      // 漏洞总数
	VulnBySeverity map[string]int `json:"vulnBySeverity"` // 按风险等级统计
	VulnByType     map[string]int `json:"vulnByType"`     // 按漏洞类型统计
	RecentTasks    []taskBrief    `json:"recentTasks"`    // 最近任务列表
}

// taskBrief 任务摘要信息。
type taskBrief struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Target string `json:"target"`
}

// handleDashboard 处理仪表盘数据请求。
func (s *apiServer) handleDashboard(w http.ResponseWriter, r *http.Request) {
	overview := s.buildDashboardOverview()
	writeJSON(w, http.StatusOK, overview)
}

// buildDashboardOverview 聚合统计仪表盘所需数据。
func (s *apiServer) buildDashboardOverview() dashboardOverview {
	// TODO: 从扫描控制器与资产控制器聚合实时数据
	return dashboardOverview{
		VulnBySeverity: map[string]int{
			"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
		},
		VulnByType:  map[string]int{},
		RecentTasks: []taskBrief{},
	}
}
