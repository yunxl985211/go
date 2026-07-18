// Package main 提供报告管理界面逻辑。
// 处理报告生成、预览、多格式导出、模板管理等前端请求。
package main

import (
	"net/http"
)

// reportFormat 报告导出格式枚举。
type reportFormat string

const (
	reportHTML reportFormat = "html"
	reportPDF  reportFormat = "pdf"
	reportXLSX reportFormat = "excel"
	reportDOCX reportFormat = "word"
)

// reportRequest 报告生成请求。
type reportRequest struct {
	TaskIDs    []string     `json:"taskIds"`
	Format     reportFormat `json:"format"`
	Template   string       `json:"template"`   // 报告模板 ID
	IncludeRaw bool         `json:"includeRaw"` // 是否包含原始证据
}

// reportMeta 报告元信息。
type reportMeta struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Format    reportFormat `json:"format"`
	CreatedAt string `json:"createdAt"`
	Size      int64  `json:"size"` // 字节数
}

// handleReport 处理报告管理请求。
func (s *apiServer) handleReport(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "generate":
		s.reportGenerate(w, r)
	case "preview":
		s.reportPreview(w, r)
	case "export":
		s.reportExport(w, r)
	case "list":
		s.reportList(w, r)
	case "templates":
		s.reportTemplates(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// reportGenerate 生成扫描报告。
func (s *apiServer) reportGenerate(w http.ResponseWriter, r *http.Request) {
	// TODO: 调用 report_controller.Generate
	writeJSON(w, http.StatusOK, reportMeta{Format: reportHTML})
}

// reportPreview 预览报告（返回 HTML 内容）。
func (s *apiServer) reportPreview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"html": ""})
}

// reportExport 导出报告为指定格式并以二进制流返回。
func (s *apiServer) reportExport(w http.ResponseWriter, r *http.Request) {
	// TODO: 根据 format 调用对应导出器
	writeJSON(w, http.StatusOK, map[string]any{"exported": true})
}

// reportList 返回已生成报告列表。
func (s *apiServer) reportList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": []reportMeta{}})
}

// reportTemplates 返回可用报告模板列表。
func (s *apiServer) reportTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": []string{"default", "executive", "technical"}})
}
