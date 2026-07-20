// Package core: worker.go 工作协程，从任务队列获取任务、调用模块、写回结果。
package core

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// ModuleFunc 模块检测函数签名
type ModuleFunc func(ctx context.Context, task *Task, target string, store *ResultStore, logger *MemoryLogger) error

// Worker 工作协程管理器
type Worker struct {
	id      string
	engine  *Engine
	logger  *MemoryLogger
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// NewWorker 创建工作协程
func NewWorker(id string, engine *Engine, logger *MemoryLogger) *Worker {
	return &Worker{
		id:     id,
		engine: engine,
		logger: logger,
		stopCh: make(chan struct{}),
	}
}

// Run 启动工作协程
func (w *Worker) Run(jobQueue <-chan Job) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		for {
			select {
			case <-w.stopCh:
				return
			case job, ok := <-jobQueue:
				if !ok {
					return
				}
				w.executeJob(job)
			}
		}
	}()
}

// executeJob 执行单个 job
func (w *Worker) executeJob(job Job) {
	defer func() {
		if r := recover(); r != nil {
			if w.logger != nil {
				w.logger.Errorf("worker %s job %s panicked: %v", w.id, job.ID, r)
			}
		}
	}()
	if job.RunFunc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := job.RunFunc(ctx); err != nil {
			if w.logger != nil {
				w.logger.Warnf("worker %s job %s failed: %v", w.id, job.ID, err)
			}
		}
	}
}

// Stop 停止工作协程
func (w *Worker) Stop() {
	close(w.stopCh)
	w.wg.Wait()
}

// ID 返回 worker ID
func (w *Worker) ID() string {
	return w.id
}

// ExecuteModule 执行指定模块
func ExecuteModule(ctx context.Context, name string, fn ModuleFunc, task *Task, target string, engine *Engine) error {
	if engine.logger != nil {
		engine.logger.Infof("executing module %s on %s (task=%s)", name, target, task.ID)
	}
	task.SetPhase(name)
	return fn(ctx, task, target, engine.store, engine.logger)
}

// RunModuleWithTimeout 带超时执行模块
func RunModuleWithTimeout(timeout time.Duration, fn ModuleFunc, task *Task, target string, engine *Engine) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return fn(ctx, task, target, engine.store, engine.logger)
}

// FormatProgress 格式化进度字符串
func FormatProgress(completed, total int) string {
	if total == 0 {
		return "0%"
	}
	pct := completed * 100 / total
	if pct > 100 {
		pct = 100
	}
	return fmt.Sprintf("%d%%", pct)
}
