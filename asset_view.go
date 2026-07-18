// Package main 提供资产管理界面逻辑。
// 处理资产列表、详情、分组、标签相关的前端请求，对接资产控制器。
package main

import (
	"encoding/json"
	"net/http"
)

// assetItem 资产条目结构。
type assetItem struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`     // host / web / service
	Target   string   `json:"target"`   // IP / 域名 / URL
	Group    string   `json:"group"`
	Tags     []string `json:"tags"`
	Discovered bool   `json:"discovered"`
}

// handleAsset 处理 /api/asset 路径下的请求。
func (s *apiServer) handleAsset(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "list":
		s.assetList(w, r)
	case "detail":
		s.assetDetail(w, r)
	case "create":
		s.assetCreate(w, r)
	case "update":
		s.assetUpdate(w, r)
	case "delete":
		s.assetDelete(w, r)
	case "groups":
		s.assetGroups(w, r)
	case "import":
		s.assetImport(w, r)
	case "export":
		s.assetExport(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// assetList 返回资产列表（支持分组/标签过滤）。
func (s *apiServer) assetList(w http.ResponseWriter, r *http.Request) {
	// TODO: 调用 asset_controller 查询
	writeJSON(w, http.StatusOK, map[string]any{"items": []assetItem{}})
}

// assetDetail 返回指定资产详情。
func (s *apiServer) assetDetail(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, assetItem{})
}

// assetCreate 新建资产。
func (s *apiServer) assetCreate(w http.ResponseWriter, r *http.Request) {
	var item assetItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// TODO: 调用 asset_controller.Create
	writeJSON(w, http.StatusOK, map[string]any{"created": true})
}

// assetUpdate 更新资产信息。
func (s *apiServer) assetUpdate(w http.ResponseWriter, r *http.Request) {
	var item assetItem
	if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// TODO: 调用 asset_controller.Update
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

// assetDelete 删除指定资产。
func (s *apiServer) assetDelete(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// assetGroups 返回/管理资产分组。
func (s *apiServer) assetGroups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": []string{}})
}

// assetImport 批量导入资产（CSV/TXT）。
func (s *apiServer) assetImport(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"imported": 0})
}

// assetExport 批量导出资产。
func (s *apiServer) assetExport(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"exported": 0})
}
