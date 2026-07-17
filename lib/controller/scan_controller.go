package controller

import (
	"net/http"
	"strconv"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// ScanController 扫描业务控制器，封装扫描任务创建、启动、暂停、终止、进度查询的业务逻辑
type ScanController struct {
	eng    *core.Engine
	stlsa  *utils.StlsaDispatcher
	cfg    *config.Config
	wsHub  *WSHub
}

// NewScanController 创建扫描控制器
func NewScanController(eng *core.Engine, stlsa *utils.StlsaDispatcher, cfg *config.Config, wsHub *WSHub) *ScanController {
	return &ScanController{eng: eng, stlsa: stlsa, cfg: cfg, wsHub: wsHub}
}

// CreateScanRequest 创建扫描任务请求
type CreateScanRequest struct {
	Name      string            `json:"name"`
	Targets   []string          `json:"targets"`
	Ports     string            `json:"ports"`
	Type      core.TaskType     `json:"type"`
	Mode      core.ScanMode     `json:"mode"`
	Template  string            `json:"template"`
	Concurrency int             `json:"concurrency"`
	Timeout   string            `json:"timeout"` // 字符串形式：10s / 1m
	Retry     int               `json:"retry"`
	Depth     int               `json:"depth"`
	WAFBypass bool              `json:"waf_bypass"`
	ProxyChain []string         `json:"proxy_chain"`
	Plugins   []string          `json:"plugins"`
	ExcludePatterns []string    `json:"exclude_patterns"`
	Extra     map[string]any    `json:"extra"`
	Priority  string            `json:"priority"` // low/normal/high/urgent
}

// HandleCreate 创建扫描任务
func (c *ScanController) HandleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use POST")
		return
	}
	var req CreateScanRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if len(req.Targets) == 0 {
		writeError(w, http.StatusBadRequest, "no_targets", "targets is required")
		return
	}
	if req.Type == "" {
		req.Type = core.TaskTypeVulnWeb
	}

	// 解析超时
	var timeout time.Duration
	if req.Timeout != "" {
		d, err := time.ParseDuration(req.Timeout)
		if err == nil {
			timeout = d
		}
	}

	// 解析优先级
	priority := core.PriorityNormal
	switch req.Priority {
	case "low":
		priority = core.PriorityLow
	case "high":
		priority = core.PriorityHigh
	case "urgent":
		priority = core.PriorityUrgent
	}

	opts := core.TaskOptions{
		Targets:         req.Targets,
		Ports:           req.Ports,
		Mode:            req.Mode,
		Type:            req.Type,
		Template:        req.Template,
		Concurrency:     req.Concurrency,
		Timeout:         timeout,
		Retry:           req.Retry,
		Depth:           req.Depth,
		EnableWAFBypass: req.WAFBypass,
		ProxyChain:      req.ProxyChain,
		Plugins:         req.Plugins,
		ExcludePatterns: req.ExcludePatterns,
		Extra:           req.Extra,
	}

	name := req.Name
	if name == "" {
		name = string(req.Type) + "-" + req.Targets[0]
	}

	task := core.NewTask(name, opts, priority)
	if err := c.eng.SubmitTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "submit_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":  task.ID,
		"state":    task.GetState().String(),
		"created":  true,
	})
}

// HandleList 列出所有任务
func (c *ScanController) HandleList(w http.ResponseWriter, r *http.Request) {
	snapshots := c.eng.Scheduler().ListTaskSnapshots()
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks": snapshots,
		"total": len(snapshots),
	})
}

// HandleGet 获取任务详情
func (c *ScanController) HandleGet(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("id")
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "missing_id", "id is required")
		return
	}
	task := c.eng.Scheduler().GetTask(taskID)
	if task == nil {
		writeError(w, http.StatusNotFound, "not_found", "task not found")
		return
	}
	writeJSON(w, http.StatusOK, task.Snapshot())
}

// HandlePause 暂停任务
func (c *ScanController) HandlePause(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("id")
	if err := c.eng.Scheduler().Pause(taskID); err != nil {
		writeError(w, http.StatusBadRequest, "pause_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "paused"})
}

// HandleResume 恢复任务
func (c *ScanController) HandleResume(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("id")
	if err := c.eng.Scheduler().Resume(taskID); err != nil {
		writeError(w, http.StatusBadRequest, "resume_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "resumed"})
}

// HandleTerminate 终止任务
func (c *ScanController) HandleTerminate(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("id")
	if err := c.eng.Scheduler().Terminate(taskID); err != nil {
		writeError(w, http.StatusBadRequest, "terminate_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "terminated"})
}

// HandleStats 返回扫描统计
func (c *ScanController) HandleStats(w http.ResponseWriter, r *http.Request) {
	stats := c.eng.Scheduler().Stats()
	stlsaStats := c.stlsa.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"scheduler": stats,
		"stlsa":     stlsaStats,
		"engine":    c.eng.Stats(),
	})
}

// parseInt 安全解析整数
func parseInt(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}
