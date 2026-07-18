// Package main 是 GOSM (Go Security Scanner) 的程序主入口。
//
// 主要职责：
//   - 初始化全局配置，解析运行参数，判断启动模式
//   - 初始化日志系统（内存级日志，禁止写入本地磁盘）
//   - 加载静态资源嵌入，初始化指纹库、字典库、POC 库
//   - 启动核心扫描引擎，初始化协程池与任务调度器
//   - 启动 Electron 桌面 GUI 模式，创建本地 API 服务与 IPC 通信通道
//   - 监听系统信号，实现优雅退出与资源回收
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"gosm/lib/config"
	"gosm/lib/controller"
	"gosm/lib/core"
	"gosm/lib/utils"
)

func main() {
	// 解析运行参数
	mode := flag.String("mode", "gui", "启动模式: gui | cli | service")
	configPath := flag.String("config", "", "自定义配置文件路径")
	target := flag.String("target", "", "CLI 模式下指定扫描目标")
	template := flag.String("template", "quick_scan", "扫描模板: quick_scan | full_scan | web_deep")
	flag.Parse()

	// 初始化全局配置
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] 配置加载失败: %v\n", err)
		os.Exit(1)
	}

	// 初始化内存级日志系统（禁止写入本地磁盘）
	logger := utils.NewMemoryLogger(cfg.LogLevel)
	logger.Info("GOSM 启动中...")

	// 加载静态资源（指纹库、字典库、POC 库，均通过 go embed 嵌入）
	if err := utils.LoadEmbeddedResources(); err != nil {
		logger.Fatalf("静态资源加载失败: %v", err)
	}

	// 启动核心扫描引擎，初始化协程池与任务调度器
	engine, err := core.NewEngine(cfg, logger)
	if err != nil {
		logger.Fatalf("扫描引擎初始化失败: %v", err)
	}
	defer engine.Shutdown()

	// 启动应用全局控制器
	appCtl := controller.NewAppController(engine, cfg, logger)

	// 监听系统信号，实现优雅退出
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	// 根据启动模式分发
	switch *mode {
	case "cli":
		if *target == "" {
			logger.Fatalf("CLI 模式必须通过 -target 指定扫描目标")
		}
		if err := appCtl.RunCLIScan(ctx, *target, *template); err != nil {
			logger.Fatalf("CLI 扫描失败: %v", err)
		}
	case "service":
		// 后台服务模式：仅启动本地 API 与被动监听
		if err := appCtl.RunServiceMode(ctx); err != nil {
			logger.Fatalf("服务模式启动失败: %v", err)
		}
	case "gui":
		fallthrough
	default:
		// GUI 模式：启动 Electron 桌面 GUI、本地 API 服务与 IPC 通信通道
		if err := appCtl.RunGUIMode(ctx); err != nil {
			logger.Fatalf("GUI 模式启动失败: %v", err)
		}
	}

	// 等待退出信号
	select {
	case sig := <-sigCh:
		logger.Infof("收到信号 %s，开始优雅退出...", sig.String())
		cancel()
	case <-ctx.Done():
	}

	logger.Info("GOSM 已退出，所有内存数据已回收")
}
