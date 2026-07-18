// Package main 提供系统管理界面逻辑。
// 处理用户权限、全局配置、插件管理、系统设置等前端请求。
package main

import (
	"net/http"
)

// systemInfo 系统运行信息。
type systemInfo struct {
	Version       string  `json:"version"`
	GoVersion     string  `json:"goVersion"`
	OS            string  `json:"os"`
	Arch          string  `json:"arch"`
	Uptime        int64   `json:"uptime"`        // 秒
	MemoryUsage   float64 `json:"memoryUsage"`   // MB
	CPUUsage      float64 `json:"cpuUsage"`      // 0-100
	Goroutines    int     `json:"goroutines"`
}

// pluginInfo 插件信息。
type pluginInfo struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"` // yaml / json / nasl
	Enabled  bool   `json:"enabled"`
	Count    int    `json:"count"` // 加载的规则数
}

// handleAdmin 处理系统管理请求。
func (s *apiServer) handleAdmin(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "systemInfo":
		s.adminSystemInfo(w, r)
	case "config":
		s.adminConfig(w, r)
	case "plugins":
		s.adminPlugins(w, r)
	case "pluginToggle":
		s.adminPluginToggle(w, r)
	case "wafConfig":
		s.adminWafConfig(w, r)
	case "tunnelConfig":
		s.adminTunnelConfig(w, r)
	case "burpConfig":
		s.adminBurpConfig(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// adminSystemInfo 返回系统运行信息。
func (s *apiServer) adminSystemInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, systemInfo{Version: "1.0.0"})
}

// adminConfig 获取/更新全局配置。
func (s *apiServer) adminConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	// TODO: 解析 body 更新配置
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

// adminPlugins 返回已加载插件列表。
func (s *apiServer) adminPlugins(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": []pluginInfo{}})
}

// adminPluginToggle 启用/禁用指定插件。
func (s *apiServer) adminPluginToggle(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"toggled": true})
}

// adminWafConfig 获取/更新 WAF 绕过全局配置。
func (s *apiServer) adminWafConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{})
}

// adminTunnelConfig 获取/更新隧道代理配置。
func (s *apiServer) adminTunnelConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{})
}

// adminBurpConfig 获取/更新 Burp 联动配置。
func (s *apiServer) adminBurpConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{})
}
