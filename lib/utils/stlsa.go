// Package utils 文件 stlsa.go：主动式漏洞扫描调度器。
//
// 主要职责：
//   - 统筹各类主动探测逻辑
//   - 根据扫描配置构造定向请求
//   - 按顺序调用各漏洞检测模块
//
// 注意：为避免与 core 包形成循环依赖（core 引用 utils.MemoryLogger），
// 本文件不直接引用 *core.Engine 与 *core.Task，而是通过 EngineProvider
// 与 TaskProvider 接口解耦，由调用方（如 controller）负责注入具体实现。
package utils

import "context"

// EngineProvider 定义主动扫描调度器对扫描引擎的最小依赖接口，
// 用于避免与 core 包形成循环依赖。
type EngineProvider interface {
	// Modules 返回已注册的模块名称列表。
	Modules() []string
}

// TaskProvider 定义主动扫描调度器对任务对象的最小依赖接口，
// 用于避免与 core 包形成循环依赖。
type TaskProvider interface {
	// Target 返回任务扫描目标。
	Target() string
	// ID 返回任务唯一标识。
	ID() string
}

// ActiveScanDispatcher 主动式漏洞扫描调度器。
type ActiveScanDispatcher struct {
	engine EngineProvider
}

// NewActiveScanDispatcher 根据扫描引擎构造主动扫描调度器。
// 参数 engine 为实现 EngineProvider 接口的对象（如 *core.Engine 由调用方适配）。
func NewActiveScanDispatcher(engine EngineProvider) *ActiveScanDispatcher {
	return &ActiveScanDispatcher{engine: engine}
}

// Dispatch 按顺序调度各主动漏洞检测模块执行扫描，stub 实现。
func (d *ActiveScanDispatcher) Dispatch(ctx context.Context, task TaskProvider) error {
	return nil
}
