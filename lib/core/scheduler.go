package core

import (
	"container/heap"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// TaskQueue 优先级任务队列，基于堆实现
type TaskQueue struct {
	mu    sync.Mutex
	items taskHeap
}

// NewTaskQueue 创建任务队列
func NewTaskQueue() *TaskQueue {
	return &TaskQueue{items: make(taskHeap, 0)}
}

// Push 推入任务
func (q *TaskQueue) Push(t *Task) {
	q.mu.Lock()
	defer q.mu.Unlock()
	heap.Push(&q.items, t)
}

// Pop 弹出最高优先级任务
func (q *TaskQueue) Pop() *Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.items.Len() == 0 {
		return nil
	}
	return heap.Pop(&q.items).(*Task)
}

// Peek 查看队首任务但不弹出
func (q *TaskQueue) Peek() *Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.items.Len() == 0 {
		return nil
	}
	return q.items[0]
}

// Len 返回队列长度
func (q *TaskQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.items.Len()
}

// Remove 移除指定任务
func (q *TaskQueue) Remove(taskID string) *Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, t := range q.items {
		if t.ID == taskID {
			return heap.Remove(&q.items, i).(*Task)
		}
	}
	return nil
}

// All 返回所有任务快照（不保证顺序）
func (q *TaskQueue) All() []*Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]*Task, len(q.items))
	copy(out, q.items)
	return out
}

// taskHeap 任务堆实现，按优先级降序，同优先级按创建时间升序
type taskHeap []*Task

func (h taskHeap) Len() int { return len(h) }
func (h taskHeap) Less(i, j int) bool {
	if h[i].Priority != h[j].Priority {
		return h[i].Priority > h[j].Priority
	}
	return h[i].CreatedAt.Before(h[j].CreatedAt)
}
func (h taskHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *taskHeap) Push(x any) {
	*h = append(*h, x.(*Task))
}

func (h *taskHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

// SchedulerStats 调度器统计
type SchedulerStats struct {
	TotalSubmitted   atomic.Int64
	TotalDispatched  atomic.Int64
	TotalCompleted   atomic.Int64
	TotalFailed      atomic.Int64
	TotalTerminated  atomic.Int64
	ActiveWorkers    atomic.Int64
	QueueLength      atomic.Int64
}

// Scheduler 任务调度器，实现多任务队列、优先级调度、并发控制、
// 超时与重试管理，支持任务暂停、恢复、终止操作。
// 采用生产者消费者模型实现任务分发。
type Scheduler struct {
	eng      *Engine
	queue    *TaskQueue
	stats    *SchedulerStats
	stopCh   chan struct{}
	stopped  atomic.Bool
	mu       sync.RWMutex
	running  map[string]*Task // 正在执行的任务
	listeners []func(SchedulerEvent)
}

// SchedulerEvent 调度器事件
type SchedulerEvent struct {
	Type   SchedulerEventType
	Task   *Task
	Time   time.Time
	Reason string
}

// SchedulerEventType 调度器事件类型
type SchedulerEventType string

const (
	SchedEventTaskSubmitted  SchedulerEventType = "task_submitted"
	SchedEventTaskDispatched SchedulerEventType = "task_dispatched"
	SchedEventTaskPaused     SchedulerEventType = "task_paused"
	SchedEventTaskResumed    SchedulerEventType = "task_resumed"
	SchedEventTaskTerminated SchedulerEventType = "task_terminated"
	SchedEventTaskCompleted  SchedulerEventType = "task_completed"
	SchedEventTaskFailed     SchedulerEventType = "task_failed"
)

// NewScheduler 创建调度器
func NewScheduler(eng *Engine) *Scheduler {
	return &Scheduler{
		eng:     eng,
		queue:   NewTaskQueue(),
		stopCh:  make(chan struct{}),
		running: make(map[string]*Task),
		stats:   &SchedulerStats{},
	}
}

// Start 启动调度器主循环
func (s *Scheduler) Start(ctx context.Context) {
	go s.dispatchLoop(ctx)
}

// Submit 提交任务到调度队列
func (s *Scheduler) Submit(task *Task) error {
	if s.stopped.Load() {
		return fmt.Errorf("scheduler stopped")
	}
	s.stats.TotalSubmitted.Add(1)
	s.queue.Push(task)
	s.stats.QueueLength.Store(int64(s.queue.Len()))
	s.emit(SchedEventTaskSubmitted, task, "")
	s.eng.logger.Infof("task %s submitted, type=%s, targets=%d", task.ID, task.Options.Type, len(task.Options.Targets))
	return nil
}

// dispatchLoop 调度主循环，从队列取任务分发给 worker pool
func (s *Scheduler) dispatchLoop(ctx context.Context) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.dispatchOnce()
		}
	}
}

// dispatchOnce 尝试分发任务
func (s *Scheduler) dispatchOnce() {
	for s.queue.Len() > 0 {
		task := s.queue.Peek()
		if task == nil {
			break
		}
		// 检查任务状态
		state := task.GetState()
		if state == TaskStateTerminated || state == TaskStateFailed || state == TaskStateCompleted {
			s.queue.Pop()
			s.stats.QueueLength.Store(int64(s.queue.Len()))
			continue
		}
		if state == TaskStatePaused {
			// 暂停任务暂时跳过，留在队列中
			break
		}
		// 弹出并分发
		s.queue.Pop()
		s.stats.QueueLength.Store(int64(s.queue.Len()))

		// 注册为运行中
		s.mu.Lock()
		s.running[task.ID] = task
		s.mu.Unlock()
		s.stats.ActiveWorkers.Add(1)

		// 异步执行
		go s.runTask(task)
	}
}

// runTask 执行任务（在独立 goroutine 中），处理超时与重试
func (s *Scheduler) runTask(task *Task) {
	defer func() {
		s.mu.Lock()
		delete(s.running, task.ID)
		s.mu.Unlock()
		s.stats.ActiveWorkers.Add(-1)
	}()

	retry := 0
	maxRetry := task.Options.Retry
	if maxRetry < 0 {
		maxRetry = 0
	}
	for {
		// 提交到 worker pool
		err := s.eng.pool.Submit(task)
		if err != nil {
			// 队列满，等一下重试
			select {
			case <-task.Context().Done():
				s.emit(SchedEventTaskTerminated, task, "cancelled before dispatch")
				s.stats.TotalTerminated.Add(1)
				return
			case <-time.After(200 * time.Millisecond):
				continue
			}
		}
		s.stats.TotalDispatched.Add(1)
		s.emit(SchedEventTaskDispatched, task, "")

		// 等待任务结束（通过 doneCh）
		select {
		case <-task.Context().Done():
			// 任务被取消
			s.emit(SchedEventTaskTerminated, task, "cancelled")
			s.stats.TotalTerminated.Add(1)
			return
		case <-task.doneCh:
			// 正常完成
			finalState := task.GetState()
			switch finalState {
			case TaskStateCompleted:
				s.stats.TotalCompleted.Add(1)
				s.emit(SchedEventTaskCompleted, task, "")
			case TaskStateFailed:
				if retry < maxRetry {
					retry++
					s.eng.logger.Infof("task %s failed, retry %d/%d", task.ID, retry, maxRetry)
					// 重置任务状态
					task.ctx, task.cancel = context.WithCancel(context.Background())
					task.SetState(TaskStatePending)
					continue
				}
				s.stats.TotalFailed.Add(1)
				s.emit(SchedEventTaskFailed, task, task.Error)
			case TaskStateTerminated:
				s.stats.TotalTerminated.Add(1)
				s.emit(SchedEventTaskTerminated, task, "terminated")
			}
			return
		}
	}
}

// Pause 暂停任务
func (s *Scheduler) Pause(taskID string) error {
	task := s.findTask(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}
	if err := task.Pause(); err != nil {
		return err
	}
	s.emit(SchedEventTaskPaused, task, "")
	return nil
}

// Resume 恢复任务
func (s *Scheduler) Resume(taskID string) error {
	task := s.findTask(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}
	if err := task.Resume(); err != nil {
		return err
	}
	s.emit(SchedEventTaskResumed, task, "")
	return nil
}

// Terminate 终止任务
func (s *Scheduler) Terminate(taskID string) error {
	task := s.findTask(taskID)
	if task == nil {
		return fmt.Errorf("task %s not found", taskID)
	}
	task.Terminate()
	s.emit(SchedEventTaskTerminated, task, "user terminated")
	return nil
}

// findTask 查找任务（先在运行中找，再在队列中找）
func (s *Scheduler) findTask(taskID string) *Task {
	s.mu.RLock()
	if t, ok := s.running[taskID]; ok {
		s.mu.RUnlock()
		return t
	}
	s.mu.RUnlock()
	if t := s.queue.Remove(taskID); t != nil {
		s.stats.QueueLength.Store(int64(s.queue.Len()))
		return t
	}
	// 也可能在 pending 队列中（已被 Pop 但还未注册为 running）
	return nil
}

// GetTask 获取任务信息
func (s *Scheduler) GetTask(taskID string) *Task {
	return s.findTask(taskID)
}

// ListTasks 列出所有任务
func (s *Scheduler) ListTasks() []*Task {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Task, 0, len(s.running))
	for _, t := range s.running {
		out = append(out, t)
	}
	out = append(out, s.queue.All()...)
	return out
}

// ListTaskSnapshots 列出所有任务快照
func (s *Scheduler) ListTaskSnapshots() []TaskSnapshot {
	tasks := s.ListTasks()
	out := make([]TaskSnapshot, len(tasks))
	for i, t := range tasks {
		out[i] = t.Snapshot()
	}
	return out
}

// Stop 停止调度器
func (s *Scheduler) Stop() {
	if s.stopped.Swap(true) {
		return
	}
	close(s.stopCh)
}

// Stats 返回调度器统计
func (s *Scheduler) Stats() *SchedulerStats {
	return s.stats
}

// OnEvent 注册调度器事件监听器
func (s *Scheduler) OnEvent(fn func(SchedulerEvent)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, fn)
}

// emit 触发事件
func (s *Scheduler) emit(t SchedulerEventType, task *Task, reason string) {
	evt := SchedulerEvent{Type: t, Task: task, Time: time.Now(), Reason: reason}
	s.mu.RLock()
	listeners := s.listeners
	s.mu.RUnlock()
	for _, fn := range listeners {
		fn(evt)
	}
}
