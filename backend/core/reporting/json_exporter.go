// json_exporter.go 实现报告的 JSON 导出能力。
//
// JSONExporter 提供两种 JSON 序列化模式:
//   - Export: 带缩进的可读 JSON,适合人工阅读与外部工具导入;
//   - ExportCompact: 紧凑 JSON,无多余空白,适合程序间传输与存储。
//
// 两种模式均使用 encoding/json 标准库,序列化失败时返回包装错误。
package reporting

import (
	"encoding/json"
	"fmt"

	"shadowless/backend/types"
)

// JSONExporter 将 types.ReportData 序列化为 JSON 字节流。
// 提供带缩进与紧凑两种模式,均通过标准库 encoding/json 实现。
//
// JSONExporter 无状态,可被并发调用 Export / ExportCompact。
type JSONExporter struct{}

// NewJSONExporter 创建一个新的 JSONExporter。
func NewJSONExporter() *JSONExporter {
	return &JSONExporter{}
}

// Export 将 ReportData 序列化为带缩进的可读 JSON。
// 缩进使用 2 个空格,与前端 JavaScript 风格一致。
// 序列化失败时返回包装错误。
func (e *JSONExporter) Export(data types.ReportData) ([]byte, error) {
	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("reporting: marshal json (indented) failed: %w", err)
	}
	return out, nil
}

// ExportCompact 将 ReportData 序列化为紧凑 JSON,无多余空白。
// 适合程序间传输与存储,体积更小。序列化失败时返回包装错误。
func (e *JSONExporter) ExportCompact(data types.ReportData) ([]byte, error) {
	out, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("reporting: marshal json (compact) failed: %w", err)
	}
	return out, nil
}
