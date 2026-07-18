// Package main 提供扫描任务界面逻辑。
// 处理扫描任务创建、启动、暂停、进度查询等前端请求，对接扫描控制器。
package main

import (
	"encoding/json"
	"net/http"
)

// scanTaskRequest 扫描任务创建/更新请求结构。
type scanTaskRequest struct {
	Name      string   `json:"name"`
	Targets   []string `json:"targets"`
	Template  string   `json:"template"`  // quick_scan / full_scan / web_deep
	Modules   []string `json:"modules"`
	Concurrency int    `json:"concurrency"`
	Timeout   int      `json:"timeout"`   // 单位：秒
}

// scanTaskStatus 扫描任务状态响应。
type scanTaskStatus struct {
	ID        string  `json:"id"`
	Status    string  `json:"status"` // pending / running / paused / done / failed
	Progress  float64 `json:"progress"`
	Stats     taskStats `json:"stats"`
}

// taskStats 任务实时统计。
type taskStats struct {
	HostsFound   int `json:"hostsFound"`
	PortsOpen    int `json:"portsOpen"`
	VulnsFound   int `json:"vulnsFound"`
	RequestsSent int `json:"requestsSent"`
}

// handleScan 处理扫描任务请求。
func (s *apiServer) handleScan(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	switch action {
	case "create":
		s.scanCreate(w, r)
	case "start":
		s.scanStart(w, r)
	case "pause":
		s.scanPause(w, r)
	case "resume":
		s.scanResume(w, r)
	case "stop":
		s.scanStop(w, r)
	case "status":
		s.scanStatus(w, r)
	case "list":
		s.scanList(w, r)
	default:
		http.Error(w, "unsupported action", http.StatusBadRequest)
	}
}

// scanCreate 创建扫描任务（不立即启动）。
func (s *apiServer) scanCreate(w http.ResponseWriter, r *http.Request) {
	var req scanTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// TODO: 校验参数合法性并调用 scan_controller.Create
	writeJSON(w, http.StatusOK, map[string]any{"id": "task-xxxx"})
}

// scanStart 启动指定扫描任务。
func (s *apiServer) scanStart(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"started": true})
}

// scanPause 暂停指定扫描任务。
func (s *apiServer) scanPause(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"paused": true})
}

// scanResume 恢复已暂停的扫描任务。
func (s *apiServer) scanResume(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"resumed": true})
}

// scanStop 终止指定扫描任务。
func (s *apiServer) scanStop(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
}

// scanStatus 查询扫描任务实时进度。
func (s *apiServer) scanStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, scanTaskStatus{Status: "pending"})
}

// scanList 返回扫描任务列表。
func (s *apiServer) scanList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": []scanTaskStatus{}})
}
