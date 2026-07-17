package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"runtime"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
)

// AppController 应用全局控制器，管理程序启动、退出、全局状态、配置热加载
type AppController struct {
	eng *core.Engine
	cfg *config.Config
}

// NewAppController 创建应用控制器
func NewAppController(eng *core.Engine, cfg *config.Config) *AppController {
	return &AppController{eng: eng, cfg: cfg}
}

// StatusResponse 状态响应
type StatusResponse struct {
	Version       string                  `json:"version"`
	BuildTime     string                  `json:"build_time"`
	GoVersion     string                  `json:"go_version"`
	OS            string                  `json:"os"`
	Arch          string                  `json:"arch"`
	Uptime        string                  `json:"uptime"`
	EngineStats   core.EngineStats        `json:"engine_stats"`
	BurpRunning   bool                    `json:"burp_running"`
	PassiveEnable bool                    `json:"passive_enable"`
	ConfigHash    string                  `json:"config_hash"`
	Timestamp     string                  `json:"timestamp"`
}

// HandleStatus 返回应用状态
func (c *AppController) HandleStatus(w http.ResponseWriter, r *http.Request) {
	stats := c.eng.Stats()
	resp := StatusResponse{
		Version:       core.Version,
		BuildTime:     core.BuildTime,
		GoVersion:     runtime.Version(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Uptime:        stats.Uptime,
		EngineStats:   stats,
		BurpRunning:   c.eng.Burp().IsRunning(),
		PassiveEnable: c.cfg.Passive.Enable,
		Timestamp:     time.Now().Format(time.RFC3339),
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleConfig 返回当前配置（隐藏敏感字段）
func (c *AppController) HandleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		// 配置热加载
		var newCfg config.Config
		if err := json.NewDecoder(r.Body).Decode(&newCfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid config: " + err.Error()})
			return
		}
		if err := newCfg.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "config invalid: " + err.Error()})
			return
		}
		config.SetGlobal(&newCfg)
		c.eng.Logger().Infof("config reloaded via API")
		writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
		return
	}
	writeJSON(w, http.StatusOK, c.cfg.Snapshot())
}

// HandleVersion 返回版本信息
func (c *AppController) HandleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"version":    core.Version,
		"build_time": core.BuildTime,
		"go_version": runtime.Version(),
	})
}

// HealthCheck 健康检查（供 Electron 主进程探活）
func (c *AppController) HealthCheck(ctx context.Context) error {
	if c.eng == nil {
		return errEngineNotReady
	}
	return nil
}

// errEngineNotReady 引擎未就绪
var errEngineNotReady = &appError{Code: "engine_not_ready", Msg: "engine not initialized"}

// appError 应用错误
type appError struct {
	Code string
	Msg  string
}

func (e *appError) Error() string { return e.Msg }

// writeJSON 统一 JSON 响应
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// 零日志原则：响应头不携带 Server 信息
	w.Header().Del("Server")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// writeError 错误响应
func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

// readJSON 解析请求体 JSON
func readJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return errEmptyBody
	}
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}

var errEmptyBody = &appError{Code: "empty_body", Msg: "request body is empty"}
