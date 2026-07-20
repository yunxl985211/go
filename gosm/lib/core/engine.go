// Package core: engine.go 扫描引擎主控。
// 负责初始化调度器、注册检测模块、执行扫描任务。
package core

import (
	"context"
	"fmt"
	"sync"
	"time"

	"gosm/lib/utils"
)

// Engine 扫描引擎
type Engine struct {
	store     *ResultStore
	logger    *MemoryLogger
	scheduler *Scheduler
	tasks     sync.Map // taskID -> *Task
	modules   map[string]ModuleFunc
	mu        sync.RWMutex
}

// NewEngine 创建引擎
func NewEngine(store *ResultStore, logger *MemoryLogger) *Engine {
	e := &Engine{
		store:   store,
		logger:  logger,
		modules: make(map[string]ModuleFunc),
	}
	e.scheduler = NewScheduler(50, logger)
	e.scheduler.Start()
	e.registerBuiltinModules()
	return e
}

// registerBuiltinModules 注册内置模块
func (e *Engine) registerBuiltinModules() {
	// 这些模块在后续阶段实现，此处注册为占位（返回 nil 不报错）
	// 实际实现时由具体模块包注入
	e.modules["host_discovery"] = placeholderModule("host_discovery")
	e.modules["port_scan"] = placeholderModule("port_scan")
	e.modules["service_fingerprint"] = placeholderModule("service_fingerprint")
	e.modules["os_fingerprint"] = placeholderModule("os_fingerprint")
	e.modules["cve_scan"] = placeholderModule("cve_scan")
	e.modules["web_crawl"] = placeholderModule("web_crawl")
	e.modules["web_vuln"] = placeholderModule("web_vuln")
	e.modules["brute"] = placeholderModule("brute")
	e.modules["compliance"] = placeholderModule("compliance")
	e.modules["poc_execute"] = placeholderModule("poc_execute")
}

// placeholderModule 占位模块（后续阶段由具体实现替换）
func placeholderModule(name string) ModuleFunc {
	return func(ctx context.Context, task *Task, target string, store *ResultStore, logger *MemoryLogger) error {
		if logger != nil {
			logger.Debugf("module %s executed (placeholder) on %s", name, target)
		}
		return nil
	}
}

// RegisterModule 注册模块（覆盖占位）
func (e *Engine) RegisterModule(name string, fn ModuleFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.modules[name] = fn
}

// Scan 启动扫描任务
func (e *Engine) Scan(targets []string, template string) (string, error) {
	// 验证模板
	res := utils.GetResources()
	if res != nil {
		if _, ok := res.ScanTemplates[template]; !ok {
			return "", fmt.Errorf("template not found: %s", template)
		}
	}

	task := NewTask(targets, template)
	e.tasks.Store(task.ID, task)
	if e.logger != nil {
		e.logger.Infof("scan task created: %s (targets=%d, template=%s)", task.ID, len(targets), template)
	}

	// 启动异步执行
	go e.executeTask(task)

	return task.ID, nil
}

// executeTask 异步执行任务
func (e *Engine) executeTask(task *Task) {
	if err := task.Transition(TaskStatusRunning); err != nil {
		if e.logger != nil {
			e.logger.Errorf("task %s transition failed: %v", task.ID, err)
		}
		return
	}

	// 解析目标
	var allTargets []string
	for _, t := range task.Targets {
		ips, err := utils.ParseIPRange(t)
		if err != nil {
			if e.logger != nil {
				e.logger.Warnf("parse target %s failed: %v", t, err)
			}
			continue
		}
		allTargets = append(allTargets, ips...)
	}

	if len(allTargets) == 0 {
		task.SetError(fmt.Errorf("no valid targets"))
		_ = task.Transition(TaskStatusFailed)
		return
	}

	totalPhases := len(e.modules)
	completed := 0

	// 按模板步骤执行
	for name, fn := range e.modules {
		if task.IsFinished() {
			break
		}
		task.SetPhase(name)
		for _, target := range allTargets {
			if err := ExecuteModule(context.Background(), name, fn, task, target, e); err != nil {
				if e.logger != nil {
					e.logger.Warnf("module %s failed on %s: %v", name, target, err)
				}
			}
		}
		completed++
		task.UpdateProgress(completed * 100 / totalPhases)
	}

	task.UpdateProgress(100)
	_ = task.Transition(TaskStatusCompleted)
	if e.logger != nil {
		e.logger.Infof("task %s completed", task.ID)
	}
}

// StopTask 停止任务
func (e *Engine) StopTask(taskID string) error {
	v, ok := e.tasks.Load(taskID)
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}
	task := v.(*Task)
	return task.Transition(TaskStatusStopped)
}

// PauseTask 暂停任务
func (e *Engine) PauseTask(taskID string) error {
	v, ok := e.tasks.Load(taskID)
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}
	task := v.(*Task)
	return task.Transition(TaskStatusPaused)
}

// ResumeTask 恢复任务
func (e *Engine) ResumeTask(taskID string) error {
	v, ok := e.tasks.Load(taskID)
	if !ok {
		return fmt.Errorf("task not found: %s", taskID)
	}
	task := v.(*Task)
	return task.Transition(TaskStatusRunning)
}

// GetTask 获取任务
func (e *Engine) GetTask(taskID string) (*Task, bool) {
	v, ok := e.tasks.Load(taskID)
	if !ok {
		return nil, false
	}
	return v.(*Task), true
}

// ListTasks 列出所有任务
func (e *Engine) ListTasks() []*Task {
	var tasks []*Task
	e.tasks.Range(func(_, v interface{}) bool {
		tasks = append(tasks, v.(*Task))
		return true
	})
	return tasks
}

// Stop 停止引擎
func (e *Engine) Stop() {
	if e.scheduler != nil {
		e.scheduler.Stop()
	}
}

// SetConcurrency 设置并发度
func (e *Engine) SetConcurrency(n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scheduler != nil {
		e.scheduler.Stop()
		e.scheduler = NewScheduler(n, e.logger)
		e.scheduler.Start()
	}
}

// WaitForTask 等待任务完成（带超时）
func (e *Engine) WaitForTask(taskID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task, ok := e.GetTask(taskID)
		if !ok {
			return fmt.Errorf("task not found")
		}
		if task.IsFinished() {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for task %s", taskID)
}
