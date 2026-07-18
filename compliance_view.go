// Package main 提供合规审计界面逻辑。
// 处理合规基线检测、结果统计、整改建议等前端请求。
package main

import (
	"net/http"
)

// complianceTask 合规检测任务。
type complianceTask struct {
	ID        string   `json:"id"`
	Standard  string   `json:"standard"`  // cis_linux / level2_windows / cis_k8s
	Targets   []string `json:"targets"`
	Status    string   `json:"status"`
}

// complianceResult 合规检测结果。
type complianceResult struct {
	TaskID       string             `json:"taskId"`
	Standard     string             `json:"standard"`
	TotalItems   int                `json:"totalItems"`
	PassedItems  int                `json:"passedItems"`
	FailedItems  int                `json:"failedItems"`
	ComplianceRate float64          `json:"complianceRate"` // 0-1
	Details      []complianceItem   `json:"details"`
}

// complianceItem 单项合规检测结果。
type complianceItem struct {
	ID         string `json:"id"`
	Category   string `json:"category"`   // 系统权限/服务配置/账户安全/...
	Title      string `json:"title"`
	Status     string `json:"status"`     // pass / fail / na
	RiskLevel  string `json:"riskLevel"`
	Suggestion string `json:"suggestion"` // 整改建议
}

// handleCompliance 处理合规审计请求。
func (s *apiServer) handleCompliance(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "standards":
		s.complianceStandards(w, r)
	case "create":
		s.complianceCreate(w, r)
	case "result":
		s.complianceResult(w, r)
	case "list":
		s.complianceList(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// complianceStandards 返回支持的合规标准列表。
func (s *apiServer) complianceStandards(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"standards": []string{"cis_linux", "level2_windows", "cis_k8s"},
	})
}

// complianceCreate 创建合规检测任务。
func (s *apiServer) complianceCreate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, complianceTask{Status: "pending"})
}

// complianceResult 返回指定合规检测任务的结果。
func (s *apiServer) complianceResult(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, complianceResult{Details: []complianceItem{}})
}

// complianceList 返回合规检测任务列表。
func (s *apiServer) complianceList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": []complianceTask{}})
}
