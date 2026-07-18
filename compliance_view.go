// compliance_view.go 合规审计界面逻辑：合规基线检测、结果统计、整改建议。
//
// 本文件为前端合规审计页面提供数据访问层，封装基线检测任务下发、
// 合规结果统计与整改建议查询等操作，是合规审计展示的数据源。
package main

import (
	"fmt"
)

// ComplianceStats 表示合规审计结果统计。
type ComplianceStats struct {
	// TotalItems 检测项总数。
	TotalItems int `json:"totalItems"`
	// PassedItems 通过项数。
	PassedItems int `json:"passedItems"`
	// FailedItems 不合规项数。
	FailedItems int `json:"failedItems"`
	// SkippedItems 跳过项数。
	SkippedItems int `json:"skippedItems"`
	// PassRate 通过率（0.0 ~ 1.0）。
	PassRate float64 `json:"passRate"`
	// LastCheckAt 最近一次检测时间（Unix 毫秒）。
	LastCheckAt int64 `json:"lastCheckAt"`
}

// ComplianceViewHandler 处理合规审计界面相关请求。
//
// 骨架阶段返回零值数据，后续将对接底层合规检测引擎。
type ComplianceViewHandler struct{}

// NewComplianceViewHandler 创建一个新的 ComplianceViewHandler 实例。
func NewComplianceViewHandler() *ComplianceViewHandler {
	return &ComplianceViewHandler{}
}

// RunBaselineCheck 对指定主机执行指定类型的基线检测。
//
// 参数：
//   - host: 目标主机地址
//   - baselineType: 基线类型，例如 cis/iso27001/level-protection
//
// 返回检测结果，结构由具体基线类型决定，故使用 interface{}。
func (h *ComplianceViewHandler) RunBaselineCheck(host, baselineType string) (interface{}, error) {
	if host == "" {
		return nil, fmt.Errorf("目标主机不能为空")
	}
	if baselineType == "" {
		return nil, fmt.Errorf("基线类型不能为空")
	}
	return nil, nil
}

// GetComplianceStats 返回合规检测结果统计。
func (h *ComplianceViewHandler) GetComplianceStats() (ComplianceStats, error) {
	return ComplianceStats{}, nil
}

// GetRemediation 返回指定检测项的整改建议。
//
// 参数 itemID 为检测项唯一标识。
func (h *ComplianceViewHandler) GetRemediation(itemID string) (string, error) {
	if itemID == "" {
		return "", fmt.Errorf("检测项 ID 不能为空")
	}
	return "", nil
}
