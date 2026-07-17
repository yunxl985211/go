package core

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"gosm/lib/config"
)

// LogLevel 日志级别。零本地日志设计：日志仅输出到 stdout / 推送到 WebSocket，不落盘。
type LogLevel string

const (
	LogDebug LogLevel = "debug"
	LogInfo  LogLevel = "info"
	LogWarn  LogLevel = "warn"
	LogError LogLevel = "error"
)

// LogEntry 实时日志条目，通过 WebSocket 推送到前端。
type LogEntry struct {
	TaskID  string    `json:"task_id"`
	Level   LogLevel  `json:"level"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

// ProgressUpdate 任务进度更新事件。
type ProgressUpdate struct {
	TaskID   string  `json:"task_id"`
	Done     int64   `json:"done"`
	Total    int64   `json:"total"`
	Percent  float64 `json:"percent"`
	State    TaskState `json:"state"`
}

// Module 是业务模块的统一接口。新增模块只需实现该接口并注册到 Engine 即可。
// 模块间通过统一的 Task / Result 数据结构交互，保障扩展性与兼容性。
type Module interface {
	Name() string
	Kind() TaskKind
	// Execute 执行扫描逻辑。通过 emitter 实时推送结果、日志、进度。
	// 应监听 ctx.Done() 以响应暂停/终止。
	Execute(ctx context.Context, task *Task, emitter ResultEmitter) error
}

// EventSink 是 Engine 对外的事件出口，由 controller 层实现并接入 WebSocket。
// 所有结果、日志、进度、任务状态变更都通过 EventSink 实时推送到前端。
type EventSink interface {
	OnResult(r *Result)
	OnLog(entry *LogEntry)
	OnProgress(p *ProgressUpdate)
	OnTaskState(taskID string, state TaskState, err string)
}

// Engine 是扫描引擎主逻辑：统筹协程调度、模块加载、任务分发的全局控制器。
// 管理全局工作协程池，负责模块的注册与生命周期管理，是所有扫描任务的总指挥。
type Engine struct {
	cfg     *config.Config
	logger  *log.Logger
	sched   *Scheduler
	store   *ResultStore
	sink    EventSink

	mu      sync.RWMutex
	modules map[TaskKind]Module
	running bool
	cancel  context.CancelFunc
}

// NewEngine 构造引擎实例。
func NewEngine(cfg *config.Config, logger *log.Logger) *Engine {
	store := NewResultStore()
	sched := newScheduler(cfg, store, logger)
	return &Engine{
		cfg:     cfg,
		logger:  logger,
		sched:   sched,
		store:   store,
		modules: make(map[TaskKind]Module),
	}
}

// SetEventSink 注入事件出口（controller 启动 WebSocket 后调用）。
func (e *Engine) SetEventSink(sink EventSink) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sink = sink
	e.sched.setSink(sink)
}

// RegisterModule 注册业务模块到引擎。模块可插拔，支持运行时注册。
func (e *Engine) RegisterModule(m Module) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.modules[m.Kind()]; exists {
		return fmt.Errorf("模块 %s 已注册", m.Kind())
	}
	e.modules[m.Kind()] = m
	e.logger.Printf("已注册模块: %s (kind=%s)", m.Name(), m.Kind())
	return nil
}

// Module 返回指定种类的模块。
func (e *Engine) Module(k TaskKind) (Module, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	m, ok := e.modules[k]
	return m, ok
}

// Start 启动引擎：初始化协程池、任务队列。
func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return fmt.Errorf("引擎已在运行")
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.sched.start(ctx)
	e.running = true
	e.logger.Printf("核心引擎已启动, 已注册模块数=%d", len(e.modules))
	return nil
}

// Stop 停止引擎：等待在途任务收尾。
func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	e.running = false
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.sched.stop()
	e.logger.Printf("核心引擎已停止")
}

// Submit 提交任务到调度器。返回任务 ID。
func (e *Engine) Submit(t *Task) error {
	e.mu.RLock()
	if !e.running {
		e.mu.RUnlock()
		return fmt.Errorf("引擎未运行")
	}
	mod, ok := e.modules[t.Kind]
	if !ok {
		e.mu.RUnlock()
		return fmt.Errorf("未注册模块: %s", t.Kind)
	}
	e.mu.RUnlock()
	return e.sched.submit(t, mod)
}

// Tasks 返回所有任务快照。
func (e *Engine) Tasks() []*Task {
	return e.sched.listTasks()
}

// Task 返回指定任务。
func (e *Engine) Task(id string) (*Task, bool) {
	return e.sched.getTask(id)
}

// Store 返回结果存储。
func (e *Engine) Store() *ResultStore { return e.store }

// Pause / Resume / Terminate 任务控制。
func (e *Engine) Pause(id string) error  { return e.sched.pause(id) }
func (e *Engine) Resume(id string) error { return e.sched.resume(id) }
func (e *Engine) Terminate(id string) error { return e.sched.terminate(id) }
