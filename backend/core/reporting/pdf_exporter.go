// pdf_exporter.go 实现报告的 PDF 导出占位。
//
// 后端不直接生成 PDF 二进制(避免引入重量级 PDF 库与字体依赖),
// 而是返回错误提示用户使用前端导出功能;同时提供 ExportHTML 辅助方法,
// 返回 HTML 字节流供前端通过浏览器打印为 PDF。
package reporting

import (
	"errors"
	"fmt"

	"shadowless/backend/types"
)

// ErrPDFGeneratedByFrontend 是 PDF 导出未在后端实现时返回的标准错误。
// 调用方应捕获此错误并提示用户使用前端导出功能。
var ErrPDFGeneratedByFrontend = errors.New("PDF 报告由前端生成,请使用前端导出功能")

// PDFExporter 是 PDF 导出占位实现。
// 后端不直接生成 PDF 二进制,而是返回错误或 HTML 字节流,
// 由前端通过浏览器打印为 PDF。
//
// PDFExporter 内部持有 HTMLExporter 引用,ExportHTML 方法委托给后者。
type PDFExporter struct {
	htmlExporter *HTMLExporter
}

// NewPDFExporter 创建一个新的 PDFExporter。
// 内部会构造一个 HTMLExporter 用于 ExportHTML 委托调用。
func NewPDFExporter() *PDFExporter {
	return &PDFExporter{
		htmlExporter: NewHTMLExporter(),
	}
}

// Export 返回 ErrPDFGeneratedByFrontend,提示调用方使用前端导出功能。
// 后端不直接生成 PDF 二进制,以避免引入重量级 PDF 库与字体依赖;
// 调用方应捕获此错误并提示前端使用浏览器打印对话框导出 PDF,
// 或调用 ExportHTML 获取 HTML 字节流后再做转换。
func (e *PDFExporter) Export(data types.ReportData) ([]byte, error) {
	return nil, fmt.Errorf("reporting: %w", ErrPDFGeneratedByFrontend)
}

// ExportHTML 返回 HTML 字节流,供前端通过浏览器打印为 PDF。
// 内部委托给 HTMLExporter.Export,渲染流程与 HTML 导出一致。
// 调用方可在前端将返回的 HTML 写入隐藏 iframe 并调用 print(),
// 或直接在新窗口打开让用户手动打印为 PDF。
func (e *PDFExporter) ExportHTML(data types.ReportData) ([]byte, error) {
	if e.htmlExporter == nil {
		e.htmlExporter = NewHTMLExporter()
	}
	return e.htmlExporter.Export(data)
}
