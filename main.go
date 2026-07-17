// Package main 是 Gosm 工具的唯一主入口。
// 负责初始化全局组件、启动后端服务、加载静态资源、对接 UI 界面。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gosm/lib/config"
	"gosm/lib/controller"
	"gosm/lib/core"
	"gosm/lib/utils"
)

func main() {
	// 命令行参数解析
	mode := flag.String("mode", "gui", "运行模式：gui(默认) / cli(命令行)")
	configPath := flag.String("config", "", "自定义配置文件路径（可选，默认使用内置配置）")
	showVersion := flag.Bool("version", false, "显示版本信息")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Gosm %s\nbuild %s\ngo %s\n", core.Version, core.BuildTime, core.GoVersion)
		return
	}

	// 加载全局配置
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] 加载配置失败: %v\n", err)
		os.Exit(1)
	}

	// 构造根上下文，用于统一管理生命周期
	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	// 监听系统信号，支持优雅退出
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		fmt.Printf("\n[INFO] 收到信号 %s，开始优雅退出...\n", sig)
		rootCancel()
	}()

	// 初始化扫描引擎（核心组件）
	eng := core.NewEngine(cfg)
	if err := eng.Init(rootCtx); err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] 初始化扫描引擎失败: %v\n", err)
		os.Exit(1)
	}
	defer eng.Shutdown()

	// 启动主动与被动扫描调度器
	stlsa := utils.NewStlsaDispatcher(eng, cfg)
	bedong := utils.NewBedongEngine(eng, cfg)
	if err := bedong.Start(rootCtx); err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] 被动扫描引擎启动失败: %v\n", err)
	}
	defer bedong.Stop()

	// 初始化业务控制器
	controllers := controller.NewAppControllers(eng, stlsa, bedong, cfg)
	if err := controllers.Start(rootCtx); err != nil {
		fmt.Fprintf(os.Stderr, "[FATAL] 业务控制器启动失败: %v\n", err)
		os.Exit(1)
	}
	defer controllers.Stop()

	fmt.Printf("[INFO] Gosm %s 启动成功，模式: %s\n", core.Version, *mode)
	fmt.Printf("[INFO] 后端服务监听: %s\n", cfg.HTTP.ListenAddr)
	fmt.Printf("[INFO] 被动代理监听: %s\n", cfg.Passive.ProxyAddr)
	fmt.Println("[INFO] 所有运行数据仅存于内存，进程退出后自动清除")

	// 等待退出信号
	<-rootCtx.Done()
	fmt.Println("[INFO] 等待正在执行的任务收尾（最长 10 秒）...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	eng.WaitShutdown(shutdownCtx)
	fmt.Println("[INFO] 已退出")
}
