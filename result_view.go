// result_view.go 扫描结果界面逻辑：漏洞结果查询、详情、风险分级、验证状态。
//
// 本文件为前端漏洞结果页面提供数据访问层，包括漏洞列表查询、详情获取、
// 验证状态更新等操作，是漏洞结果展示与管理的数据源。
package main

import (
	"fmt"
)

// VulnFilter 表示漏洞列表查询的过滤条件。
type VulnFilter struct {
	// TaskID 关联的扫描任务 ID，空表示不限。
	TaskID string `json:"taskId,omitempty"`
	// Severity 严重级别，例如 high/medium/low/info。
	Severity string `json:"severity,omitempty"`
	// Status 验证状态，例如 confirmed/false_positive/pending。
	Status string `json:"status,omitempty"`
	// Keyword 关键词，匹配漏洞标题、描述、目标。
	Keyword string `json:"keyword,omitempty"`
	// Page 页码，从 1 开始。
	Page int `json:"page,omitempty"`
	// PageSize 每页数量。
	PageSize int `json:"pageSize,omitempty"`
}

// VulnItem 表示漏洞列表中的单条摘要记录。
type VulnItem struct {
	// ID 漏洞记录唯一标识。
	ID string `json:"id"`
	// TaskID 关联扫描任务 ID。
	TaskID string `json:"taskId"`
	// Title 漏洞标题。
	Title string `json:"title"`
	// Severity 严重级别。
	Severity string `json:"severity"`
	// Target 受影响目标。
	Target string `json:"target"`
	// Status 验证状态。
	Status string `json:"status"`
	// FoundAt 发现时间（Unix 毫秒）。
	FoundAt int64 `json:"foundAt"`
}

// VulnDetail 表示漏洞详情，包含完整描述、修复建议与证据。
type VulnDetail struct {
	// VulnItem 摘要信息。
	VulnItem
	// Description 详细描述。
	Description string `json:"description"`
	// Solution 修复建议。
	Solution string `json:"solution"`
	// References 参考链接列表。
	References []string `json:"references,omitempty"`
	// Evidence 验证证据原始数据。
	Evidence []byte `json:"evidence,omitempty"`
	// CVE 关联 CVE 编号。
	CVE string `json:"cve,omitempty"`
}

// ResultViewHandler 处理扫描结果界面相关请求。
//
// 骨架阶段返回零值数据，后续将对接底层漏洞存储。
type ResultViewHandler struct{}

// NewResultViewHandler 创建一个新的 ResultViewHandler 实例。
func NewResultViewHandler() *ResultViewHandler {
	return &ResultViewHandler{}
}

// ListVulns 按过滤条件返回漏洞列表。
func (h *ResultViewHandler) ListVulns(filter VulnFilter) ([]VulnItem, error) {
	_ = filter
	return []VulnItem{}, nil
}

// GetVulnDetail 返回指定 ID 的漏洞详情。
func (h *ResultViewHandler) GetVulnDetail(id string) (*VulnDetail, error) {
	if id == "" {
		return nil, fmt.Errorf("漏洞 ID 不能为空")
	}
	return nil, nil
}

// UpdateVerifyStatus 更新指定漏洞的验证状态。
//
// 参数 status 取值：confirmed/false_positive/pending。
func (h *ResultViewHandler) UpdateVerifyStatus(id string, status string) error {
	if id == "" {
		return fmt.Errorf("漏洞 ID 不能为空")
	}
	if status == "" {
		return fmt.Errorf("验证状态不能为空")
	}
	return nil
}
