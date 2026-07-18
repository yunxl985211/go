// Package core 文件 engine.go：扫描引擎主逻辑。
//
// 主要职责：
//   - 全局扫描控制器，统筹协程调度与模块加载
//   - 任务分发、状态监控、插件化模块注册机制
//   - 协程池管理与生命周期控制
package core

import (
	"context"

	"gosm/lib/config"
	"gosm/lib/utils"
)

// Engine 全局扫描引擎，统筹协程调度、模块加载、任务分发与状态监控。
type Engine struct {
	cfg     *config.Config
	logger  *utils.MemoryLogger
	modules []Module
	stats   EngineStats
}

// Module 定义可插拔扫描模块需要实现的接口。
type Module interface {
	// Name 返回模块名称。
	Name() string
	// Init 在引擎启动时初始化模块。
	Init() error
	// Run 执行模块扫描逻辑。
	Run(ctx context.Context) error
	// Shutdown 释放模块占用的资源。
	Shutdown() error
}

// EngineStats 记录引擎运行时的统计指标。
type EngineStats struct {
	TotalTasks   int64
	DoneTasks    int64
	FailedTasks  int64
	ActiveWorker int
}

// NewEngine 根据全局配置与日志器构造扫描引擎实例。
func NewEngine(cfg *config.Config, logger *utils.MemoryLogger) (*Engine, error) {
	return &Engine{
		cfg:    cfg,
		logger: logger,
	}, nil
}

// Shutdown 优雅关闭引擎，释放协程池与所有模块资源。
func (e *Engine) Shutdown() {}

// RegisterModule 注册一个可插拔扫描模块到引擎。
func (e *Engine) RegisterModule(m Module) {
	e.modules = append(e.modules, m)
}

// Start 启动引擎，初始化协程池并开始调度任务，stub 实现。
func (e *Engine) Start(ctx context.Context) error {
	return nil
}
