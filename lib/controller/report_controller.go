// Package controller 文件 report_controller.go：报告控制器。
//
// 主要职责：
//   - 扫描报告生成与预览
//   - 多格式导出（HTML/PDF/Excel/Word）
//   - 内置多套报告模板管理
package controller

// ReportTemplate 是报告模板描述信息。
type ReportTemplate struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
}

// ReportController 是报告控制器，负责报告生成与多格式导出。
type ReportController struct {
	templates []ReportTemplate
}

// NewReportController 创建报告控制器实例。
func NewReportController() *ReportController {
	return &ReportController{
		templates: []ReportTemplate{
			{ID: "default", Name: "默认报告模板", Format: "html"},
			{ID: "executive", Name: "高管摘要模板", Format: "pdf"},
		},
	}
}

// Generate 按指定格式生成扫描报告，返回报告字节流。
func (r *ReportController) Generate(taskID string, format string) ([]byte, error) {
	// 骨架实现：后续按格式渲染报告模板
	return nil, nil
}

// Preview 生成报告预览内容。
func (r *ReportController) Preview(taskID string) ([]byte, error) {
	// 骨架实现：后续生成 HTML 预览
	return nil, nil
}

// ListTemplates 列出内置报告模板。
func (r *ReportController) ListTemplates() []ReportTemplate {
	return r.templates
}
