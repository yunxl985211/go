package controller

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gosm/lib/core"
)

// AssetController 资产管理控制器，实现资产的增删改查、分组、标签、批量导入导出管理。
// 资产数据存储于内存，支持手动导出。
type AssetController struct {
	eng *core.Engine
}

// NewAssetController 创建资产管理控制器
func NewAssetController(eng *core.Engine) *AssetController {
	return &AssetController{eng: eng}
}

// HandleList 列出资产
func (c *AssetController) HandleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	assets := c.eng.Assets().List()
	// 应用过滤
	if group := q.Get("group"); group != "" {
		filtered := assets[:0]
		for _, a := range assets {
			if a.Group == group {
				filtered = append(filtered, a)
			}
		}
		assets = filtered
	}
	if tag := q.Get("tag"); tag != "" {
		filtered := assets[:0]
		for _, a := range assets {
			for _, t := range a.Tags {
				if t == tag {
					filtered = append(filtered, a)
					break
				}
			}
		}
		assets = filtered
	}
	if keyword := q.Get("keyword"); keyword != "" {
		kw := strings.ToLower(keyword)
		filtered := assets[:0]
		for _, a := range assets {
			if strings.Contains(strings.ToLower(a.Target), kw) ||
				strings.Contains(strings.ToLower(a.Product), kw) {
				filtered = append(filtered, a)
			}
		}
		assets = filtered
	}
	// 分组列表
	groups := make(map[string]int)
	for _, a := range c.eng.Assets().List() {
		groups[a.Group]++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"assets": assets,
		"total":  len(assets),
		"groups": groups,
	})
}

// HandleGet 获取资产详情
func (c *AssetController) HandleGet(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	target := r.URL.Query().Get("target")
	var asset *core.Asset
	var ok bool
	if id != "" {
		asset, ok = c.eng.Assets().Get(id)
	} else if target != "" {
		asset, ok = c.eng.Assets().GetByTarget(target)
	}
	if !ok || asset == nil {
		writeError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	// 关联漏洞
	results := c.eng.Results().ListByTarget(asset.Target)
	writeJSON(w, http.StatusOK, map[string]any{
		"asset":     asset,
		"vulnerabilities": results,
	})
}

// UpsertAssetRequest 资产更新请求
type UpsertAssetRequest struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Target  string            `json:"target"`
	Port    int               `json:"port"`
	Service string            `json:"service"`
	Product string            `json:"product"`
	Version string            `json:"version"`
	OS      string            `json:"os"`
	Tags    []string          `json:"tags"`
	Group   string            `json:"group"`
	Attrs   map[string]string `json:"attrs"`
}

// HandleUpsert 新增/更新资产
func (c *AssetController) HandleUpsert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use POST/PUT")
		return
	}
	var req UpsertAssetRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Target == "" {
		writeError(w, http.StatusBadRequest, "missing_target", "target is required")
		return
	}
	asset := &core.Asset{
		ID:      req.ID,
		Type:    req.Type,
		Target:  req.Target,
		Port:    req.Port,
		Service: req.Service,
		Product: req.Product,
		Version: req.Version,
		OS:      req.OS,
		Tags:    req.Tags,
		Group:   req.Group,
		Attrs:   req.Attrs,
		FoundBy: "manual",
	}
	if asset.Type == "" {
		asset.Type = "host"
	}
	c.eng.Assets().Upsert(asset)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"asset":  asset,
	})
}

// HandleDelete 删除资产
func (c *AssetController) HandleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing_id", "id is required")
		return
	}
	if !c.eng.Assets().Delete(id) {
		writeError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// HandleImport 批量导入资产
func (c *AssetController) HandleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use POST")
		return
	}
	var req struct {
		Assets []UpsertAssetRequest `json:"assets"`
		Group  string               `json:"group"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	success := 0
	failed := 0
	for _, a := range req.Assets {
		if a.Target == "" {
			failed++
			continue
		}
		asset := &core.Asset{
			Type:    a.Type,
			Target:  a.Target,
			Port:    a.Port,
			Service: a.Service,
			Product: a.Product,
			Version: a.Version,
			OS:      a.OS,
			Tags:    a.Tags,
			Group:   req.Group,
			Attrs:   a.Attrs,
			FoundBy: "import",
		}
		if asset.Type == "" {
			asset.Type = "host"
		}
		c.eng.Assets().Upsert(asset)
		success++
	}
	writeJSON(w, http.StatusOK, map[string]int{
		"success": success,
		"failed":  failed,
	})
}

// HandleExport 导出所有资产
func (c *AssetController) HandleExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	assets := c.eng.Assets().List()
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=gosm-assets.json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"exported_at": time.Now().Format(time.RFC3339),
			"total":       len(assets),
			"assets":      assets,
		})
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=gosm-assets.csv")
		var b strings.Builder
		b.WriteString("ID,Type,Target,Port,Service,Product,Version,OS,Group,FoundBy\n")
		for _, a := range assets {
			b.WriteString(strings.Join([]string{
				a.ID, a.Type, a.Target,
				itoa(a.Port), a.Service, a.Product, a.Version, a.OS, a.Group, a.FoundBy,
			}, ",") + "\n")
		}
		_, _ = w.Write([]byte(b.String()))
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "unsupported format: "+format)
	}
}

// itoa 整数转字符串，0 返回空字符串（用于 CSV 导出）
func itoa(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}
