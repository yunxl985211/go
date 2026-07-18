// Package main 提供 Linux 与 macOS 系统下的桌面窗口初始化与系统原生 API 适配。
// Windows 由 Electron 主进程直接拉起 Go 二进制，不走本适配层。
package main

import (
	"fmt"

	"gosm/lib/controller"
)

// startCrossPlatformGUI 在 Linux/macOS 下启动桌面 GUI。
// 流程：启动本地 API 服务 -> 拉起 Electron 子进程 -> 等待退出。
func startCrossPlatformGUI(app *controller.AppController) error {
	if err := app.StartLocalAPI(); err != nil {
		return fmt.Errorf("start local api: %w", err)
	}
	if err := launchElectronProcess(); err != nil {
		return fmt.Errorf("launch electron: %w", err)
	}
	return nil
}

// startWindowsGUI 在 Windows 下启动桌面 GUI。
// Windows 平台由 Electron 主进程直接拉起 Go 二进制，因此此处仅启动本地 API。
func startWindowsGUI(app *controller.AppController) error {
	return app.StartLocalAPI()
}

// launchElectronProcess 拉起 Electron 主进程。
// TODO: 实现子进程管理、stdout/stderr 转发、退出码处理
func launchElectronProcess() error {
	// TODO: 根据平台定位 electron 可执行文件并启动
	return nil
}
