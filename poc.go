// Package main 提供 POC 管理 UI 逻辑。
// 处理前端 POC 管理相关请求，实现 POC 增删改查、导入导出、分类管理的后端逻辑。
package main

import (
	"encoding/json"
	"net/http"
)

// handlePOC 处理 /api/poc 路径下的请求，按 action 分发到具体子操作。
func (s *apiServer) handlePOC(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "list":
		s.pocList(w, r)
	case "detail":
		s.pocDetail(w, r)
	case "import":
		s.pocImport(w, r)
	case "export":
		s.pocExport(w, r)
	case "classify":
		s.pocClassify(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// pocList 返回 POC 列表（支持按类型、年份、CVE 编号过滤）。
func (s *apiServer) pocList(w http.ResponseWriter, r *http.Request) {
	// TODO: 调用 plugins 层加载 POC 元数据并返回
	writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
}

// pocDetail 返回指定 POC 的完整内容。
func (s *apiServer) pocDetail(w http.ResponseWriter, r *http.Request) {
	// TODO: 根据 id 加载 POC 详情
	writeJSON(w, http.StatusOK, map[string]any{})
}

// pocImport 处理 POC 文件导入（YAML/JSON）。
func (s *apiServer) pocImport(w http.ResponseWriter, r *http.Request) {
	// TODO: 解析上传文件并加载到内存 POC 库
	writeJSON(w, http.StatusOK, map[string]any{"imported": 0})
}

// pocExport 导出选中的 POC 集合为压缩包。
func (s *apiServer) pocExport(w http.ResponseWriter, r *http.Request) {
	// TODO: 打包选中 POC 并以二进制流返回
	writeJSON(w, http.StatusOK, map[string]any{"exported": 0})
}

// pocClassify 对 POC 库进行重新分类（按漏洞类型/年份/CVE）。
func (s *apiServer) pocClassify(w http.ResponseWriter, r *http.Request) {
	// TODO: 重新构建 POC 分类索引
	writeJSON(w, http.StatusOK, map[string]any{"classified": true})
}

// writeJSON 统一 JSON 响应输出工具。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
