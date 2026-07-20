// Package main is the entry point of gosm backend server.
// gosm 后端服务入口：解析端口参数、初始化内存日志、加载内嵌数据、启动 API 服务。
// 零本地日志约束：所有输出仅通过 stdout（端口）和 WebSocket（日志）。
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gosm/lib/core"
	"gosm/lib/utils"
)

var (
	// Version 编译时可通过 -ldflags 注入
	Version = "1.0.0"
	// EmbedFS 内嵌的资源文件系统（由 lib/utils 暴露）
)

func main() {
	port := flag.Int("port", 0, "监听端口，0 表示随机端口")
	flag.Parse()

	// 初始化内存日志（零本地日志约束）
	logger := core.NewMemoryLogger(10000)
	logger.Info(fmt.Sprintf("gosm backend %s starting...", Version))

	// 初始化内嵌资源 FS
	utils.Init(EmbedDataFS)

	// 加载内嵌资源到全局
	if err := utils.LoadAllResources(); err != nil {
		logger.Error(fmt.Sprintf("load embed resources failed: %v", err))
		os.Exit(1)
	}
	logger.Info("embed resources loaded")

	// 初始化全局结果存储与引擎
	store := core.NewResultStore(1000)
	engine := core.NewEngine(store, logger)
	logger.Info("scan engine initialized")

	// 初始化 API 路由
	router := SetupRouter(engine, store, logger)

	// 启动 HTTP 服务
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Error(fmt.Sprintf("listen failed: %v", err))
		os.Exit(1)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port

	srv := &http.Server{
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// 关键：将实际端口打印到 stdout，供 Electron 主进程捕获
	fmt.Fprintf(os.Stdout, "GOSM_PORT=%d\n", actualPort)
	logger.Info(fmt.Sprintf("listening on 127.0.0.1:%d", actualPort))

	// 信号处理：优雅退出
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutting down...")
		_ = srv.Close()
		os.Exit(0)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logger.Error(fmt.Sprintf("serve failed: %v", err))
		os.Exit(1)
	}
}
