// Package main 是无影(Shadowless)漏洞扫描器的 Wails 应用入口,
// 负责加载前端资源、创建后端 App 并启动 Wails 运行时窗口。
package main

import (
	"embed"
	"log"

	"shadowless/backend"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

// assets 嵌入前端构建产物,由 Wails 资源服务器对外提供。
//
//go:embed all:frontend/dist
var assets embed.FS

// main 是程序入口,创建后端 App 实例并启动 Wails 窗口。
// 窗口大小 1280x800,标题为"无影 Shadowless v3.0"。
func main() {
	app := backend.NewApp()
	err := wails.Run(&options.App{
		Title:            "无影 Shadowless v3.0",
		Width:            1280,
		Height:           800,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 27, G: 38, B: 54, A: 1},
		OnStartup:        app.Startup,
		OnShutdown:       app.Shutdown,
		Bind:             []interface{}{app},
	})
	if err != nil {
		// 仅在程序启动失败的退出路径上使用 log.Fatalf,
		// 不写文件日志,属于退出前的最后处理。
		log.Fatalf("wails run failed: %v", err)
	}
}
