// Package main 是 Gosm 工具的唯一入口。
// Gosm 是基于 Go 后端 + Electron + Vue3 前端的跨平台图形化综合网络安全漏洞扫描工具。
// 本入口负责初始化全局组件、启动后端 HTTP/WebSocket 服务与 UI 界面。
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gosm/lib/config"
	"gosm/lib/controller"
	"gosm/lib/core"
	"gosm/lib/modules/discovery"
	"gosm/lib/utils"
)

func main() {
	// 解析命令行参数。Gosm 默认以 GUI 模式启动，开发模式下可指定 --no-ui 仅启动后端服务便于联调。
	mode := flag.String("mode", "gui", "启动模式: gui(默认) | headless(仅后端)")
	addr := flag.String("addr", "127.0.0.1:17890", "后端 HTTP/WebSocket 监听地址")
	flag.Parse()

	// 1. 加载全局配置。Gosm 遵循零本地日志设计，配置仅存于内存。
	cfg := config.Load()

	// 2. 初始化日志器：仅输出到 stdout，不落盘。
	logger := log.New(os.Stdout, "[gosm] ", log.LstdFlags|log.Lmsgprefix)
	logger.Printf("Gosm 启动中，模式=%s 监听=%s", *mode, *addr)

	// 3. 初始化静态资源（指纹、字典、POC 等通过 embed 嵌入二进制）。
	if err := utils.LoadEmbeddedResources(); err != nil {
		logger.Fatalf("加载静态资源失败: %v", err)
	}
	logger.Printf("静态资源加载完成: HTTP指纹=%d UA=%d 端口服务=%d",
		utils.HTTPFingerprintCount(), utils.UACount(), utils.PortServiceCount())

	// 4. 初始化核心引擎：扫描调度器、任务管理、结果处理。
	engine := core.NewEngine(cfg, logger)
	if err := engine.Start(); err != nil {
		logger.Fatalf("核心引擎启动失败: %v", err)
	}
	// 注册业务模块（可插拔，按需启用）。当前垂直切片启用资产发现模块。
	if err := engine.RegisterModule(discovery.New()); err != nil {
		logger.Fatalf("注册资产发现模块失败: %v", err)
	}
	defer engine.Stop()

	// 5. 初始化业务控制器：对接 UI 层，封装业务场景统一调用接口。
	appCtrl := controller.NewAppController(cfg, engine, logger)
	scanCtrl := controller.NewScanController(engine, logger)

	// 6. 启动本地 HTTP + WebSocket 服务（前后端通信枢纽）。
	server := controller.NewServer(*addr, appCtrl, scanCtrl, engine, logger)
	go func() {
		if err := server.Start(); err != nil {
			logger.Fatalf("HTTP 服务启动失败: %v", err)
		}
	}()

	// 给服务一点启动时间，然后打印访问地址。
	time.Sleep(100 * time.Millisecond)
	logger.Printf("后端服务已就绪: http://%s", *addr)
	logger.Printf("WebSocket 端点: ws://%s/ws", *addr)
	logger.Printf("健康检查: http://%s/api/health", *addr)

	// 7. GUI 模式下启动 Electron 桌面窗口；headless 模式仅运行后端，便于开发联调。
	if *mode == "gui" {
		logger.Printf("GUI 模式：准备拉起 Electron 桌面窗口")
		if err := launchElectron(*addr); err != nil {
			logger.Printf("Electron 启动失败，回退到 headless 模式: %v", err)
		}
	} else {
		logger.Printf("headless 模式：仅后端服务运行中，前端可通过 http://%s 访问", *addr)
	}

	// 8. 等待退出信号，优雅关闭。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Println()
	logger.Printf("收到退出信号，正在关闭...")
}

// launchElectron 启动 Electron 子进程加载桌面 UI。
// 在未编译前端或缺少 Electron 运行时时会回退到 headless 模式，由调用方处理。
func launchElectron(addr string) error {
	// 查找 ui/electron/main.js。开发环境下需要 npm install + npm run dev 后才能使用。
	electronEntry := "ui/electron/main.js"
	if _, err := os.Stat(electronEntry); err != nil {
		return fmt.Errorf("electron 入口不存在: %s", electronEntry)
	}
	// 通过环境变量告知 Electron 后端地址。
	_ = os.Setenv("GOSM_BACKEND_ADDR", addr)
	// 这里仅做占位实现：实际生产环境通过 electron-builder 打包后由二进制直接拉起。
	// 开发模式下用户应手动执行 cd ui && npm run dev。
	return fmt.Errorf("开发模式下请手动执行: cd ui && npm run dev (后端地址已写入 GOSM_BACKEND_ADDR=%s)", addr)
}
