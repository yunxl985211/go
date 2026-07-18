//go:build linux || darwin

// linux-gui.go 跨平台 GUI 适配层：Linux 与 macOS 系统下桌面窗口初始化、
// 系统原生 API 适配、GUI 启动入口、兼容性处理。
//
// 本文件仅在 linux/darwin 平台下参与编译，负责屏蔽不同桌面环境（X11/Wayland/Cocoa）
// 的差异，为上层提供统一的 GUI 初始化与系统托盘接入能力。
package main

import (
	"fmt"
)

// initDesktopGUI 初始化桌面 GUI 运行环境。
//
// 在 Linux 下检测 X11/Wayland 显示服务，在 macOS 下对接 Cocoa，
// 完成 GUI 子系统启动前的环境准备工作。
// 骨架阶段返回 nil，待后续接入原生绑定。
func initDesktopGUI() error {
	return nil
}

// createNativeWindow 创建原生桌面窗口。
//
// 参数：
//   - title: 窗口标题
//   - width: 窗口初始宽度（像素）
//   - height: 窗口初始高度（像素）
//
// 骨架阶段仅校验参数并返回 nil。
func createNativeWindow(title string, width, height int) error {
	if title == "" {
		return fmt.Errorf("窗口标题不能为空")
	}
	if width <= 0 || height <= 0 {
		return fmt.Errorf("窗口尺寸必须为正数: width=%d height=%d", width, height)
	}
	return nil
}

// setupSystemTray 初始化系统托盘图标与菜单。
//
// 在 Linux 下对接 StatusNotifierItem，在 macOS 下对接 NSStatusItem，
// 骨架阶段返回 nil。
func setupSystemTray() error {
	return nil
}
