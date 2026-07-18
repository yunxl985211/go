package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"gosm/lib/utils"
)

// Module is a pluggable scan module. Engine calls Plan() to enumerate the
// work units a module wants to run for a task, then submits them to the
// scheduler. Implementations: discovery, vuln_web, plugins, etc.
type Module interface {
	Name() string
	Plan(task *Task) []WorkUnit
}

// Engine is the global scan controller. It holds registered modules and
// a reference to the in-memory logger.
type Engine struct {
	mu       sync.RWMutex
	modules  []Module
	registry map[string]struct{}
	log      *utils.Logger
	taskCtr  int64
}

// NewEngine returns an Engine with an empty module registry.
func NewEngine(log *utils.Logger) *Engine {
	return &Engine{
		registry: make(map[string]struct{}),
		log:      log,
	}
}

// Register adds a module. Idempotent on Name().
func (e *Engine) Register(m Module) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.registry[m.Name()]; ok {
		return
	}
	e.registry[m.Name()] = struct{}{}
	e.modules = append(e.modules, m)
	if e.log != nil {
		e.log.Infof("module registered: %s", m.Name())
	}
}

// Modules returns the registered module names (snapshot).
func (e *Engine) Modules() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	names := make([]string, 0, len(e.modules))
	for _, m := range e.modules {
		names = append(names, m.Name())
	}
	return names
}

// RunTask executes a task synchronously: plans units from each enabled
// module, submits them to a scheduler, and waits for completion.
//
// If task.Config.Modules is non-empty, only those modules are planned;
// otherwise all registered modules run.
func (e *Engine) RunTask(ctx context.Context, task *Task) error {
	task.Status = StatusRunning
	task.StartedAt = time.Now()

	sched := NewScheduler(task)
	defer sched.Close()

	enabled := make(map[string]struct{}, len(task.Config.Modules))
	for _, m := range task.Config.Modules {
		enabled[m] = struct{}{}
	}

	e.mu.RLock()
	modules := make([]Module, 0, len(e.modules))
	for _, m := range e.modules {
		if len(enabled) == 0 {
			modules = append(modules, m)
			continue
		}
		if _, ok := enabled[m.Name()]; ok {
			modules = append(modules, m)
		}
	}
	e.mu.RUnlock()

	// Plan phase: collect all units, set total for progress.
	var allUnits []WorkUnit
	for _, m := range modules {
		if task.Canceled() {
			task.MarkCompleted("canceled before planning completed")
			return nil
		}
		units := m.Plan(task)
		if e.log != nil {
			e.log.Infof("module %s planned %d units", m.Name(), len(units))
		}
		allUnits = append(allUnits, units...)
	}
	task.SetTotal(len(allUnits))

	// Submit phase.
	submitted := 0
	for _, u := range allUnits {
		if task.Canceled() {
			break
		}
		if !sched.Submit(u) {
			break
		}
		submitted++
	}

	if e.log != nil {
		e.log.Infof("task %s submitted %d/%d units", task.ID, submitted, len(allUnits))
	}

	// Wait for shutdown. Close() drains the queue and joins workers.
	// Honour ctx cancellation by canceling the task.
	done := make(chan struct{})
	go func() {
		sched.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		task.Cancel()
		<-done
	}

	if err := ctx.Err(); err != nil && task.Status != StatusCanceled {
		task.MarkCompleted(fmt.Sprintf("context: %v", err))
		return nil
	}
	if task.Status == StatusCanceled {
		return nil
	}
	task.MarkCompleted("")
	return nil
}

// NextTaskID returns a monotonic task id.
func (e *Engine) NextTaskID() string {
	n := atomic.AddInt64(&e.taskCtr, 1)
	return fmt.Sprintf("task-%d-%d", time.Now().Unix(), n)
}
