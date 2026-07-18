// Package controller 中的 report_controller.go 文件实现报告控制器。
// 负责扫描报告的生成、预览、多格式导出（HTML/PDF/Excel/Word），
// 内置多套报告模板（默认、行政摘要、技术详情等），支持模板扩展。
package controller

import (
	"context"
	"io"
	"time"
)

// ReportFormat 报告导出格式。
type ReportFormat string

const (
	// ReportFormatHTML HTML 格式。
	ReportFormatHTML ReportFormat = "html"
	// ReportFormatPDF PDF 格式。
	ReportFormatPDF ReportFormat = "pdf"
	// ReportFormatExcel Excel 格式。
	ReportFormatExcel ReportFormat = "excel"
	// ReportFormatWord Word 格式。
	ReportFormatWord ReportFormat = "word"
)

// ReportTemplate 表示一套报告模板。
type ReportTemplate struct {
	ID          string        // 模板 ID
	Name        string        // 模板名称
	Description string        // 模板描述
	Format      ReportFormat  // 适用格式
	Content     []byte        // 模板内容（HTML/Markdown 等）
}

// Report 表示一份已生成的扫描报告。
type Report struct {
	ID         string       // 报告 ID
	Name       string       // 报告名称
	TaskIDs    []string     // 关联任务 ID
	Format     ReportFormat // 报告格式
	Template   string       // 使用的模板 ID
	IncludeRaw bool         // 是否包含原始证据
	Content    []byte       // 报告内容
	Size       int64        // 报告字节数
	CreatedAt  time.Time    // 生成时间
}

// ReportController 报告控制器。
type ReportController struct {
	templates map[string]*ReportTemplate // 模板表
	reports   map[string]*Report         // 已生成报告表
}

// NewReportController 创建报告控制器实例并加载内置模板。
func NewReportController() *ReportController {
	// TODO: 初始化控制器，加载 default/executive/technical 等内置模板
	return nil
}

// Generate 基于指定任务结果生成扫描报告。
func (c *ReportController) Generate(ctx context.Context, taskIDs []string, format ReportFormat, template string, includeRaw bool) (*Report, error) {
	// TODO: 拉取任务结果，应用模板渲染，
	//  按 format 转换为最终格式，写入 reports 表
	return nil, nil
}

// Preview 生成报告预览（HTML 字符串）。
func (c *ReportController) Preview(reportID string) (string, error) {
	// TODO: 从 reports 读取，返回 HTML 字符串供前端预览
	return "", nil
}

// Export 将指定报告导出为指定格式，写入 writer。
func (c *ReportController) Export(reportID string, format ReportFormat, w io.Writer) error {
	// TODO: 查找报告，按目标格式转换内容，
	//  写入 writer（PDF/Excel/Word 调用对应导出器）
	return nil
}

// List 返回已生成报告列表。
func (c *ReportController) List() []*Report {
	// TODO: 返回 reports 中的报告列表
	return nil
}

// Get 返回指定报告详情。
func (c *ReportController) Get(reportID string) (*Report, error) {
	// TODO: 查找并返回报告
	return nil, nil
}

// Templates 返回可用报告模板列表。
func (c *ReportController) Templates() []*ReportTemplate {
	// TODO: 返回 templates 中的模板列表
	return nil
}

// RegisterTemplate 注册自定义报告模板。
func (c *ReportController) RegisterTemplate(t *ReportTemplate) error {
	// TODO: 校验模板 ID 唯一，写入 templates 表
	return nil
}

// Remove 删除指定报告。
func (c *ReportController) Remove(reportID string) error {
	// TODO: 从 reports 中删除
	return nil
}

// renderHTML 基于 HTML 模板与任务数据渲染报告内容。
func (c *ReportController) renderHTML(template *ReportTemplate, data any) ([]byte, error) {
	// TODO: 使用 html/template 渲染模板
	return nil, nil
}

// exportPDF 将 HTML 内容转换为 PDF。
func (c *ReportController) exportPDF(html []byte) ([]byte, error) {
	// TODO: 调用 PDF 转换库或外部命令生成 PDF
	return nil, nil
}

// exportExcel 将报告数据导出为 Excel 表格。
func (c *ReportController) exportExcel(data any) ([]byte, error) {
	// TODO: 构造 Excel 工作簿并填充数据
	return nil, nil
}

// exportWord 将 HTML 内容转换为 Word 文档。
func (c *ReportController) exportWord(html []byte) ([]byte, error) {
	// TODO: 调用 Word 文档生成器构造 .docx
	return nil, nil
}
