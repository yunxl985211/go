// Package main 提供 Go 侧 UI API 层。
// 封装所有前端可调用的后端接口，处理 IPC 与 HTTP 请求，
// 调用业务控制器返回结果，是前端与后端业务的桥梁。
package main

import (
	"net/http"

	"gosm/lib/controller"
)

// apiServer 统一管理前端可调用的后端接口路由。
type apiServer struct {
	app *controller.AppController
	mux *http.ServeMux
}

// newAPIServer 创建 API 服务实例并注册全部路由。
func newAPIServer(app *controller.AppController) *apiServer {
	s := &apiServer{
		app: app,
		mux: http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// registerRoutes 注册所有前端可调用的后端接口路由。
func (s *apiServer) registerRoutes() {
	// 仪表盘
	s.mux.HandleFunc("/api/dashboard", s.handleDashboard)
	// 资产管理
	s.mux.HandleFunc("/api/asset", s.handleAsset)
	// 扫描任务
	s.mux.HandleFunc("/api/scan", s.handleScan)
	// 扫描结果
	s.mux.HandleFunc("/api/result", s.handleResult)
	// 报告管理
	s.mux.HandleFunc("/api/report", s.handleReport)
	// 合规审计
	s.mux.HandleFunc("/api/compliance", s.handleCompliance)
	// 系统管理
	s.mux.HandleFunc("/api/admin", s.handleAdmin)
	// POC 管理
	s.mux.HandleFunc("/api/poc", s.handlePOC)
	// 主窗口管理
	s.mux.HandleFunc("/api/window", s.handleWindow)
}

// ServeHTTP 实现 http.Handler 接口，转发到内部 mux。
func (s *apiServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}
