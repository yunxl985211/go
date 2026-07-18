// api.go Go 侧 UI API 层：封装所有前端可调用的后端接口，处理 IPC 与 HTTP 请求，
// 调用业务控制器返回结果，作为前端与后端业务桥梁。
//
// 本文件定义 UIAPIIServer 本地 HTTP 服务、APIHandler 处理器抽象以及统一的
// APIRequest/APIResponse 数据契约，供 Electron 渲染层通过 IPC 或 HTTP 调用。
package main

import (
	"context"
	"fmt"
	"sync"

	"gosm/lib/controller"
)

// APIHandler 定义单个 API 端点的处理函数签名。
//
// 接收 APIRequest 作为入参，返回 APIResponse 与错误。
type APIHandler func(req APIRequest) (APIResponse, error)

// APIRequest 表示前端发起的统一请求结构。
type APIRequest struct {
	// Path 请求路径，例如 "/scan/create"。
	Path string `json:"path"`
	// Method HTTP 方法，例如 GET/POST。
	Method string `json:"method"`
	// Payload 请求体原始数据，由各 Handler 自行解析。
	Payload []byte `json:"payload,omitempty"`
	// Headers 请求头键值对。
	Headers map[string]string `json:"headers,omitempty"`
}

// APIResponse 表示后端统一响应结构。
type APIResponse struct {
	// Code 业务状态码，0 表示成功，非 0 表示业务错误。
	Code int `json:"code"`
	// Message 状态描述信息。
	Message string `json:"message"`
	// Data 业务数据载荷，已序列化为字节数组。
	Data []byte `json:"data,omitempty"`
}

// UIAPIServer 是面向前端的本地 HTTP API 服务。
//
// 持有扫描、报告、资产三个业务控制器，并维护路径到 APIHandler 的路由表，
// 通过 Start 方法对外提供服务。
type UIAPIServer struct {
	addr      string
	scanCtl   *controller.ScanController
	reportCtl *controller.ReportController
	assetCtl  *controller.AssetController
	handlers  map[string]APIHandler
	mu        sync.RWMutex
}

// NewUIAPIServer 创建一个新的 UIAPIServer 实例。
//
// 参数：
//   - addr: 本地监听地址，例如 "127.0.0.1:8421"
//   - scanCtl: 扫描控制器
//   - reportCtl: 报告控制器
//   - assetCtl: 资产控制器
func NewUIAPIServer(addr string, scanCtl *controller.ScanController, reportCtl *controller.ReportController, assetCtl *controller.AssetController) *UIAPIServer {
	return &UIAPIServer{
		addr:      addr,
		scanCtl:   scanCtl,
		reportCtl: reportCtl,
		assetCtl:  assetCtl,
		handlers:  make(map[string]APIHandler),
	}
}

// Start 启动本地 API 服务并阻塞直到上下文取消。
//
// 骨架阶段仅校验地址与上下文，待后续接入 net/http Server。
func (s *UIAPIServer) Start(ctx context.Context) error {
	if s.addr == "" {
		return fmt.Errorf("API 服务监听地址为空")
	}
	if ctx == nil {
		return fmt.Errorf("上下文不能为 nil")
	}
	<-ctx.Done()
	return nil
}

// RegisterHandler 注册指定路径的 API 处理器。
//
// 若路径已存在则覆盖原有处理器。
func (s *UIAPIServer) RegisterHandler(path string, handler APIHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[path] = handler
}

// Handle 根据请求路径分发到已注册的处理器并返回响应。
//
// 若未找到对应处理器，返回错误响应。
func (s *UIAPIServer) Handle(req APIRequest) (APIResponse, error) {
	s.mu.RLock()
	handler, ok := s.handlers[req.Path]
	s.mu.RUnlock()
	if !ok {
		return APIResponse{Code: 404, Message: "未注册的 API 路径: " + req.Path}, nil
	}
	return handler(req)
}
