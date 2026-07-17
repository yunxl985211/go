package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Module 是业务模块的统一接口。
// 新增模块只需实现此接口，注册到扫描引擎即可，无需修改原有代码。
type Module interface {
	// Name 模块唯一标识，对应 TaskType
	Name() string
	// Init 模块初始化，引擎启动时调用一次
	Init(eng *Engine) error
	// Execute 执行具体扫描任务，由 worker 调用
	Execute(ctx context.Context, task *Task, eng *Engine) error
	// Destroy 模块销毁，引擎关闭时调用
	Destroy() error
}

// ModuleRegistry 模块注册中心
type ModuleRegistry struct {
	mu      sync.RWMutex
	modules map[string]Module
}

// NewModuleRegistry 创建模块注册中心
func NewModuleRegistry() *ModuleRegistry {
	return &ModuleRegistry{modules: make(map[string]Module)}
}

// Register 注册模块
func (r *ModuleRegistry) Register(m Module) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := m.Name()
	if _, exists := r.modules[name]; exists {
		return fmt.Errorf("module %s already registered", name)
	}
	r.modules[name] = m
	return nil
}

// Unregister 卸载模块
func (r *ModuleRegistry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.modules, name)
}

// Get 获取模块
func (r *ModuleRegistry) Get(name string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.modules[name]
	return m, ok
}

// All 返回所有已注册模块
func (r *ModuleRegistry) All() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, 0, len(r.modules))
	for _, m := range r.modules {
		out = append(out, m)
	}
	return out
}

// WorkerStats worker 运行统计
type WorkerStats struct {
	TasksDone      atomic.Int64
	TasksFailed    atomic.Int64
	ResultsProduced atomic.Int64
	ActiveTimeNs   atomic.Int64
	LastActiveUnix atomic.Int64
}

// Utilization 返回利用率（活跃时间占比）
func (s *WorkerStats) Utilization() float64 {
	active := s.ActiveTimeNs.Load()
	if active == 0 {
		return 0
	}
	last := s.LastActiveUnix.Load()
	if last == 0 {
		return 0
	}
	uptime := time.Since(time.Unix(0, last))
	if uptime <= 0 {
		return 0
	}
	return float64(active) / float64(uptime.Nanoseconds()) * 100
}

// Worker 工作协程单元，执行具体扫描任务。
// 每个 worker 是一个独立的 Go 协程，由调度器统一分配任务。
type Worker struct {
	ID       int
	eng      *Engine
	stats    *WorkerStats
	stopCh   chan struct{}
	stopped  atomic.Bool
	currentTask atomic.Pointer[Task]
}

// NewWorker 创建 worker
func NewWorker(id int, eng *Engine) *Worker {
	return &Worker{
		ID:     id,
		eng:    eng,
		stopCh: make(chan struct{}),
		stats:  &WorkerStats{},
	}
}

// Run 启动 worker 主循环
// 从 taskCh 持续拉取任务执行，直到收到 stopCh 信号或 ctx 取消
func (w *Worker) Run(ctx context.Context, taskCh <-chan *Task) {
	defer w.stopped.Store(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.stopCh:
			return
		case task := <-taskCh:
			if task == nil {
				continue
			}
			w.executeTask(ctx, task)
		}
	}
}

// executeTask 执行单个任务
func (w *Worker) executeTask(ctx context.Context, task *Task) {
	w.currentTask.Store(task)
	defer w.currentTask.Store(nil)

	activeStart := time.Now()
	defer func() {
		elapsed := time.Since(activeStart)
		w.stats.ActiveTimeNs.Add(int64(elapsed))
		w.stats.LastActiveUnix.Store(time.Now().UnixNano())
	}()

	// 状态切换：pending -> running
	if task.GetState() == TaskStatePending {
		task.SetState(TaskStateRunning)
	}

	// 处理暂停
	if err := task.WaitPausePoint(); err != nil {
		// 任务被取消
		w.stats.TasksFailed.Add(1)
		return
	}

	// 定位模块
	module, ok := w.eng.modules.Get(string(task.Options.Type))
	if !ok {
		w.stats.TasksFailed.Add(1)
		task.Fail(fmt.Errorf("module %s not found", task.Options.Type))
		return
	}

	// 执行模块逻辑，捕获 panic
	err := w.safeExecute(ctx, task, module)
	if err != nil {
		w.stats.TasksFailed.Add(1)
		task.Fail(err)
		w.eng.logger.Errorf("worker %d task %s failed: %v", w.ID, task.ID, err)
		return
	}

	// 完成
	if task.GetState() != TaskStateTerminated && task.GetState() != TaskStateFailed {
		task.Complete()
	}
	w.stats.TasksDone.Add(1)
}

// safeExecute 安全执行模块（捕获 panic）
func (w *Worker) safeExecute(ctx context.Context, task *Task, module Module) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("module %s panic: %v", module.Name(), r)
			w.eng.logger.Errorf("panic in module %s: %v\n%s", module.Name(), r, captureStack())
		}
	}()
	return module.Execute(ctx, task, w.eng)
}

// Stop 停止 worker（不强制中断当前任务）
func (w *Worker) Stop() {
	if w.stopped.Swap(true) {
		return
	}
	close(w.stopCh)
}

// CurrentTask 返回当前正在执行的任务（可能为 nil）
func (w *Worker) CurrentTask() *Task {
	return w.currentTask.Load()
}

// Stats 返回 worker 统计
func (w *Worker) Stats() *WorkerStats {
	return w.stats
}

// captureStack 简化版堆栈捕获
func captureStack() string {
	// 标准库 runtime/debug.Stack 会引入额外依赖，这里简化为占位
	// 实际堆栈由 logger 在 panic 时打印
	return "(enable runtime/debug for full stack)"
}

// workerPool 协程池管理
type workerPool struct {
	workers []*Worker
	taskCh  chan *Task
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// newWorkerPool 创建协程池
func newWorkerPool(size int, eng *Engine) *workerPool {
	ctx, cancel := context.WithCancel(context.Background())
	pool := &workerPool{
		workers: make([]*Worker, size),
		taskCh:  make(chan *Task, size*4),
		ctx:     ctx,
		cancel:  cancel,
	}
	for i := 0; i < size; i++ {
		pool.workers[i] = NewWorker(i, eng)
	}
	return pool
}

// Start 启动所有 worker
func (p *workerPool) Start() {
	for _, w := range p.workers {
		p.wg.Add(1)
		go func(w *Worker) {
			defer p.wg.Done()
			w.Run(p.ctx, p.taskCh)
		}(w)
	}
}

// Submit 提交任务到池
func (p *workerPool) Submit(task *Task) error {
	select {
	case p.taskCh <- task:
		return nil
	case <-p.ctx.Done():
		return fmt.Errorf("worker pool stopped")
	default:
		return fmt.Errorf("worker pool queue full")
	}
}

// Stop 停止协程池
func (p *workerPool) Stop() {
	p.cancel()
	close(p.taskCh)
	p.wg.Wait()
}

// Resize 动态调整协程池大小（仅支持扩大，缩小通过自然退出）
func (p *workerPool) Resize(newSize int) {
	if newSize <= len(p.workers) {
		return
	}
	for i := len(p.workers); i < newSize; i++ {
		w := NewWorker(i, p.workers[0].eng)
		p.workers = append(p.workers, w)
		p.wg.Add(1)
		go func(w *Worker) {
			defer p.wg.Done()
			w.Run(p.ctx, p.taskCh)
		}(w)
	}
}

// Stats 返回所有 worker 的统计
func (p *workerPool) Stats() []*WorkerStats {
	out := make([]*WorkerStats, len(p.workers))
	for i, w := range p.workers {
		out[i] = w.stats
	}
	return out
}
