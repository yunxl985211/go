// main_window.go 主窗口管理：Go 侧主窗口生命周期、窗口参数配置、
// 原生菜单与托盘绑定。
//
// 本文件封装主窗口的创建、显示、隐藏、标题更新与关闭回调等能力，
// 屏蔽底层 GUI 框架差异，为上层提供统一的窗口控制接口。
package main

import (
	"fmt"
	"sync"
)

// WindowConfig 描述主窗口的初始配置参数。
type WindowConfig struct {
	// Title 窗口标题。
	Title string `json:"title"`
	// Width 窗口初始宽度（像素）。
	Width int `json:"width"`
	// Height 窗口初始高度（像素）。
	Height int `json:"height"`
	// MinWidth 窗口最小宽度，0 表示不限制。
	MinWidth int `json:"minWidth,omitempty"`
	// MinHeight 窗口最小高度，0 表示不限制。
	MinHeight int `json:"minHeight,omitempty"`
	// Resizable 是否允许调整大小。
	Resizable bool `json:"resizable"`
	// Center 是否居中显示。
	Center bool `json:"center"`
	// Icon 窗口图标路径。
	Icon string `json:"icon,omitempty"`
}

// MainWindow 表示应用主窗口的 Go 侧控制句柄。
//
// 维护窗口配置与生命周期回调，骨架阶段不持有实际原生窗口资源。
type MainWindow struct {
	cfg     WindowConfig
	visible bool
	mu      sync.Mutex
	onClose func()
}

// NewMainWindow 根据给定配置创建主窗口实例。
func NewMainWindow(cfg WindowConfig) *MainWindow {
	return &MainWindow{
		cfg:     cfg,
		visible: false,
	}
}

// Show 显示主窗口并使其获得焦点。
//
// 骨架阶段仅校验配置并置位可见标志。
func (w *MainWindow) Show() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cfg.Width <= 0 || w.cfg.Height <= 0 {
		return fmt.Errorf("窗口尺寸非法: width=%d height=%d", w.cfg.Width, w.cfg.Height)
	}
	w.visible = true
	return nil
}

// Hide 隐藏主窗口但不销毁。
func (w *MainWindow) Hide() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.visible = false
}

// SetTitle 更新主窗口标题。
func (w *MainWindow) SetTitle(title string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cfg.Title = title
}

// OnClose 注册窗口关闭回调函数。
//
// 当窗口被关闭时回调将被触发一次。
func (w *MainWindow) OnClose(handler func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onClose = handler
}
