// Package core 提供 GOSM 核心扫描引擎。
// 仅作为 controller 包编译依赖的最小桩实现，完整协程池与调度逻辑待后续补充。
package core

import (
	"gosm/lib/config"
)

// Engine 核心扫描引擎，管理协程池与任务调度器。
type Engine struct {
	cfg *config.Config
	// TODO: 补充 ants 协程池、任务调度器、结果汇聚器等字段
}

// NewEngine 创建核心扫描引擎实例。
func NewEngine(cfg *config.Config) *Engine {
	// TODO: 初始化协程池与任务调度器，绑定配置
	return &Engine{cfg: cfg}
}

// Start 启动核心扫描引擎。
func (e *Engine) Start() error {
	// TODO: 启动协程池与调度器，预热连接
	return nil
}

// Stop 停止核心扫描引擎并释放资源。
func (e *Engine) Stop() {
	// TODO: 优雅关闭协程池，清理任务队列
}
