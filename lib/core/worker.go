// Package core 文件 worker.go：工作协程单元实现。
//
// 主要职责：
//   - 执行具体扫描任务的最小单元
//   - 请求构造、调用检测模块、超时控制
//   - panic 自动恢复、独立会话状态
package core

import "context"

// Worker 表示执行扫描任务的最小工作协程单元。
type Worker struct {
	id      int
	engine  *Engine
	session WorkerSession
}

// WorkerSession 描述单个 Worker 的独立会话状态。
type WorkerSession struct {
	ID      string
	Cookies map[string]string
	Headers map[string]string
}

// WorkerContext 封装 Worker 执行任务时的上下文信息。
type WorkerContext struct {
	TaskID   string
	WorkerID int
}

// NewWorker 构造一个新的工作协程单元。
func NewWorker(id int, engine *Engine) *Worker {
	return &Worker{
		id:     id,
		engine: engine,
	}
}

// Run 执行指定任务，stub 实现。
func (w *Worker) Run(ctx context.Context, task *Task) error {
	return nil
}
