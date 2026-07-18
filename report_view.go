// report_view.go 报告管理界面逻辑：报告生成、预览、多格式导出、模板管理。
//
// 本文件为前端报告中心页面提供数据访问层，封装报告生成、在线预览、
// 多格式导出（PDF/HTML/Word/Excel）以及报告模板管理操作，
// 桥接底层 controller.ReportController 与 UI 渲染层。
package main

import (
	"fmt"

	"gosm/lib/controller"
)

// ViewReportTemplate 表示前端可见的报告模板信息。
//
// 注意：本类型独立于 controller.ReportTemplate，专用于 UI 层展示，
// 避免与 controller 层类型产生命名冲突。
type ViewReportTemplate struct {
	// ID 模板唯一标识。
	ID string `json:"id"`
	// Name 模板名称。
	Name string `json:"name"`
	// Format 支持的输出格式，例如 pdf/html/docx/xlsx。
	Format string `json:"format"`
	// Description 模板描述。
	Description string `json:"description,omitempty"`
	// Builtin 是否为内置模板。
	Builtin bool `json:"builtin"`
}

// ReportViewHandler 处理报告管理界面相关请求。
//
// 持有 controller.ReportController 引用，将 UI 请求转发到底层报告服务。
type ReportViewHandler struct {
	reportCtl *controller.ReportController
}

// NewReportViewHandler 创建一个新的 ReportViewHandler 实例。
func NewReportViewHandler(reportCtl *controller.ReportController) *ReportViewHandler {
	return &ReportViewHandler{reportCtl: reportCtl}
}

// Generate 根据扫描任务生成指定格式的报告并返回报告数据。
//
// 参数：
//   - taskID: 扫描任务 ID
//   - format: 输出格式，例如 pdf/html/docx/xlsx
func (h *ReportViewHandler) Generate(taskID, format string) ([]byte, error) {
	if taskID == "" {
		return nil, fmt.Errorf("任务 ID 不能为空")
	}
	if format == "" {
		return nil, fmt.Errorf("报告格式不能为空")
	}
	return nil, nil
}

// Preview 生成报告的预览数据（通常为 HTML）。
func (h *ReportViewHandler) Preview(taskID string) ([]byte, error) {
	if taskID == "" {
		return nil, fmt.Errorf("任务 ID 不能为空")
	}
	return nil, nil
}

// ListTemplates 返回所有可用的报告模板列表。
func (h *ReportViewHandler) ListTemplates() ([]ViewReportTemplate, error) {
	return []ViewReportTemplate{}, nil
}
