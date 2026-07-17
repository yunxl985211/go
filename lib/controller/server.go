package controller

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"gosm/lib/core"
)

//go:embed all:static
var staticFS embed.FS

// Server 是本地 HTTP + WebSocket 服务，前后端通信枢纽。
// 普通业务请求走 HTTP 接口；实时数据推送（进度/日志/结果）走 WebSocket 长连接。
type Server struct {
	addr     string
	app      *AppController
	scan     *ScanController
	engine   *core.Engine
	hub      *hub
	logger   *log.Logger
	upgrader websocket.Upgrader
	httpSrv  *http.Server
}

// NewServer 构造服务实例。
func NewServer(addr string, app *AppController, scan *ScanController, engine *core.Engine, logger *log.Logger) *Server {
	h := newHub(logger)
	engine.SetEventSink(h) // 注入事件出口：引擎事件 → WebSocket 广播
	return &Server{
		addr:     addr,
		app:      app,
		scan:     scan,
		engine:   engine,
		hub:      h,
		logger:   logger,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 4096,
			CheckOrigin:     func(r *http.Request) bool { return true }, // 本地服务，放宽来源校验
		},
	}
}

// Start 启动 HTTP + WebSocket 服务。
func (s *Server) Start() error {
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.httpSrv = &http.Server{
		Addr:    s.addr,
		Handler: requestLogger(s.logger, mux),
	}
	return s.httpSrv.ListenAndServe()
}

// Shutdown 优雅关闭。
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv == nil {
		return nil
	}
	return s.httpSrv.Shutdown(ctx)
}

// registerRoutes 注册所有 HTTP 路由。
func (s *Server) registerRoutes(mux *http.ServeMux) {
	// WebSocket 端点
	mux.HandleFunc("/ws", s.handleWS)

	// API 路由
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/scan", s.handleCreateScan)            // POST 创建
	mux.HandleFunc("/api/scan/tasks", s.handleListTasks)       // GET 列表
	mux.HandleFunc("/api/scan/tasks/", s.handleTaskDetail)     // /api/scan/tasks/{id}[/(results|control)]

	// 静态资源：前端 Vue3 构建产物（SPA）
	s.serveStatic(mux)
}

// ---- WebSocket ----

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.Printf("WebSocket 升级失败: %v", err)
		return
	}
	s.hub.register(conn)
	defer s.hub.unregister(conn)

	// 推送一次当前所有任务状态作为初始快照
	tasks := s.engine.Tasks()
	for _, t := range tasks {
		s.hub.broadcast(toMessage("task_state", map[string]any{
			"task_id": t.ID, "state": string(t.State),
		}))
	}

	// 读循环：保持连接 + 处理客户端 ping
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			return
		}
	}
}

// ---- API handlers ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "gosm",
		"time":    time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.Config())
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.app.Stats())
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errMsg("仅支持 POST"))
		return
	}
	var req CreateScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errMsg("请求体解析失败: "+err.Error()))
		return
	}
	taskID, err := s.scan.CreateScan(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errMsg(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": taskID})
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	tasks := s.scan.ListTasks()
	// 返回精简快照：包含进度信息
	out := make([]map[string]any, 0, len(tasks))
	for _, t := range tasks {
		done, total, pct := t.Progress()
		out = append(out, map[string]any{
			"id":         t.ID,
			"name":       t.Name,
			"kind":       string(t.Kind),
			"targets":    t.Targets,
			"state":      string(t.State),
			"priority":   t.Priority,
			"created_at": t.CreatedAt,
			"started_at": t.StartedAt,
			"ended_at":   t.EndedAt,
			"duration":   t.Duration().String(),
			"done":       done,
			"total":      total,
			"percent":    pct,
			"result_count": s.engine.Store().Count(t.ID),
			"error":      t.Error,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": out})
}

// handleTaskDetail 处理 /api/scan/tasks/{id} 与子路径 results / control / stats。
func (s *Server) handleTaskDetail(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/scan/tasks/")
	parts := strings.SplitN(path, "/", 2)
	taskID := parts[0]
	if taskID == "" {
		writeJSON(w, http.StatusBadRequest, errMsg("缺少 task_id"))
		return
	}
	sub := ""
	if len(parts) == 2 {
		sub = parts[1]
	}

	task, ok := s.scan.GetTask(taskID)
	if !ok {
		writeJSON(w, http.StatusNotFound, errMsg("任务不存在"))
		return
	}

	switch sub {
	case "", "detail":
		done, total, pct := task.Progress()
		writeJSON(w, http.StatusOK, map[string]any{
			"task":        task,
			"done":        done,
			"total":       total,
			"percent":     pct,
			"duration":    task.Duration().String(),
			"result_count": s.engine.Store().Count(taskID),
		})
	case "results":
		results := s.scan.GetResults(taskID)
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id": taskID,
			"count":   len(results),
			"results": results,
			"stats":   s.scan.GetStats(taskID),
		})
	case "stats":
		writeJSON(w, http.StatusOK, s.scan.GetStats(taskID))
	case "control":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errMsg("仅支持 POST"))
			return
		}
		var body struct {
			Action string `json:"action"` // pause | resume | terminate
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, errMsg("请求体解析失败: "+err.Error()))
			return
		}
		var err error
		switch body.Action {
		case "pause":
			err = s.scan.Pause(taskID)
		case "resume":
			err = s.scan.Resume(taskID)
		case "terminate":
			err = s.scan.Terminate(taskID)
		default:
			writeJSON(w, http.StatusBadRequest, errMsg("未知操作: "+body.Action))
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errMsg(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": body.Action})
	default:
		writeJSON(w, http.StatusNotFound, errMsg("未知子路径: "+sub))
	}
}

// ---- 静态资源（前端 SPA）----

func (s *Server) serveStatic(mux *http.ServeMux) {
	dist, err := fs.Sub(staticFS, "static")
	if err != nil {
		s.logger.Printf("静态资源子目录不可用: %v", err)
		return
	}
	fileServer := http.FileServer(http.FS(dist))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// API 与 WebSocket 路径不在此处理
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/ws" {
			http.NotFound(w, r)
			return
		}
		// SPA 回退：找不到的路径都返回 index.html
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path != "" {
			if _, err := fs.Stat(dist, path); err != nil {
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				fileServer.ServeHTTP(w, r2)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}

// ---- 辅助函数 ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func errMsg(msg string) map[string]any {
	return map[string]any{"error": msg}
}

func requestLogger(logger *log.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		logger.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

// 确保 sync 包被引用（用于后续扩展时并发安全增强）。
var _ = sync.WaitGroup{}
var _ = fmt.Sprintf
