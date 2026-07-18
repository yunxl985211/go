// Package main 提供 Go 侧主窗口生命周期管理。
// 负责主窗口参数配置、原生菜单与托盘的绑定逻辑。
package main

import (
	"encoding/json"
	"net/http"
)

// windowConfig 主窗口配置参数。
type windowConfig struct {
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	MinWidth   int    `json:"minWidth"`
	MinHeight  int    `json:"minHeight"`
	Title      string `json:"title"`
	Resizable  bool   `json:"resizable"`
	Fullscreen bool   `json:"fullscreen"`
}

// defaultWindowConfig 返回主窗口默认配置。
func defaultWindowConfig() windowConfig {
	return windowConfig{
		Width:      1440,
		Height:     900,
		MinWidth:   1024,
		MinHeight:  680,
		Title:      "GOSM - Go Security Scanner",
		Resizable:  true,
		Fullscreen: false,
	}
}

// handleWindow 处理主窗口管理请求（如获取/更新窗口配置、控制窗口状态）。
func (s *apiServer) handleWindow(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, defaultWindowConfig())
	case http.MethodPost:
		var cfg windowConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// TODO: 通过 IPC 通知 Electron 主进程更新窗口配置
		writeJSON(w, http.StatusOK, map[string]any{"updated": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
