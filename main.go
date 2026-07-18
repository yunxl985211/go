// Package main 是 GOSM 程序主入口。
// 负责初始化全局配置、加载静态资源、启动核心扫描引擎与本地 API 服务，
// 并根据启动模式拉起 Electron 桌面 GUI 或纯命令行模式。
//
// 全程采用内存级日志，禁止向磁盘写入任何日志/缓存文件，保障扫描操作无痕性。
package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"gosm/lib/config"
	"gosm/lib/controller"
	"gosm/lib/core"
	"gosm/lib/utils"
)

// runtimeMode 标识当前程序运行模式。
type runtimeMode int

const (
	modeGUI runtimeMode = iota // 桌面 GUI 模式（默认）
	modeCLI                    // 纯命令行模式
)

func main() {
	// 1. 解析运行参数，判断启动模式
	mode := parseArgs(os.Args[1:])

	// 2. 初始化全局配置（默认配置与用户配置合并，仅驻留内存）
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] load config failed: %v\n", err)
		os.Exit(1)
	}

	// 3. 初始化内存日志系统（禁止写入本地磁盘）
	initMemoryLogger()

	// 4. 加载静态资源（指纹库、字典库、POC 库，均通过 go embed 嵌入）
	if err := utils.LoadEmbeddedResources(); err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] load embedded resources failed: %v\n", err)
		os.Exit(1)
	}

	// 5. 启动核心扫描引擎（初始化协程池与任务调度器）
	engine := core.NewEngine(cfg)
	if err := engine.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] engine start failed: %v\n", err)
		os.Exit(1)
	}

	// 6. 启动业务控制器
	app := controller.NewAppController(engine, cfg)

	// 7. 根据模式启动 GUI 或 CLI
	switch mode {
	case modeGUI:
		if err := startGUI(app); err != nil {
			fmt.Fprintf(os.Stderr, "[FATAL] gui start failed: %v\n", err)
			os.Exit(1)
		}
	case modeCLI:
		startCLI(app)
	}

	// 8. 监听系统信号，优雅退出与资源回收
	waitForSignal(app)
}

// parseArgs 解析命令行参数，返回运行模式。
// 默认为 GUI 模式；传入 --cli 时切换为命令行模式。
func parseArgs(args []string) runtimeMode {
	for _, a := range args {
		switch a {
		case "--cli", "-c":
			return modeCLI
		case "--version", "-v":
			fmt.Println("GOSM v1.0.0")
			os.Exit(0)
		case "--help", "-h":
			printUsage()
			os.Exit(0)
		}
	}
	return modeGUI
}

// printUsage 输出命令行帮助说明。
func printUsage() {
	fmt.Println(`GOSM - Go Security Scanner
Usage:
  gosm                 启动桌面 GUI 模式（默认）
  gosm --cli           启动纯命令行模式
  gosm --version       显示版本信息
  gosm --help          显示帮助信息`)
}

// initMemoryLogger 初始化内存级日志系统。
// 全程禁止写入本地磁盘，退出后自动清除。
func initMemoryLogger() {
	// TODO: 初始化基于内存环形缓冲的 logger
	runtime.GOMAXPROCS(runtime.NumCPU())
}

// startGUI 启动桌面 GUI 模式。
// 在不同平台下创建本地 API 服务并拉起 Electron 主进程。
func startGUI(app *controller.AppController) error {
	// Linux/macOS 走 linux-gui.go 跨平台适配层
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		return startCrossPlatformGUI(app)
	}
	// Windows 由 Electron 主进程直接拉起 Go 二进制
	return startWindowsGUI(app)
}

// startCLI 启动纯命令行模式，仅暴露本地 HTTP API。
func startCLI(app *controller.AppController) {
	_ = app.StartLocalAPI()
}

// waitForSignal 监听系统信号，实现优雅退出与资源回收。
func waitForSignal(app *controller.AppController) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	sig := <-sigCh
	fmt.Printf("\n[INFO] received signal: %s, shutting down...\n", sig)
	app.Shutdown()
}
