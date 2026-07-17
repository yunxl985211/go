package core

import (
	"container/heap"
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"gosm/lib/config"
)

// pendingItem 是优先级队列项。Priority 越大越优先（紧急任务优先）。
type pendingItem struct {
	task *Task
	mod  Module
	seq  int64 // 入队序号，保证同优先级 FIFO
}

// priorityQueue 实现 heap.Interface，按优先级降序、入队序号升序排列。
type priorityQueue struct {
	items []*pendingItem
}

func (pq *priorityQueue) Len() int { return len(pq.items) }
func (pq *priorityQueue) Less(i, j int) bool {
	if pq.items[i].task.Priority != pq.items[j].task.Priority {
		return pq.items[i].task.Priority > pq.items[j].task.Priority
	}
	return pq.items[i].seq < pq.items[j].seq
}
func (pq *priorityQueue) Swap(i, j int)       { pq.items[i], pq.items[j] = pq.items[j], pq.items[i] }
func (pq *priorityQueue) Push(x any)          { pq.items = append(pq.items, x.(*pendingItem)) }
func (pq *priorityQueue) Pop() any {
	old := pq.items
	n := len(old)
	x := old[n-1]
	pq.items = old[:n-1]
	return x
}

// Scheduler 是任务调度器：多任务队列、优先级调度、并发控制、超时与重试管理。
// 支持任务暂停、恢复、终止操作，采用生产者消费者模型实现任务分发，保障高并发下的系统稳定性。
type Scheduler struct {
	cfg    *config.Config
	store  *ResultStore
	logger *log.Logger
	sink   EventSink

	mu       sync.Mutex
	pq       priorityQueue
	tasks    map[string]*Task
	nextSeq  int64
	running  bool
	parent   context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	// 并发信号量：限制同时执行的任务数
	concurrencySem chan struct{}
}

func newScheduler(cfg *config.Config, store *ResultStore, logger *log.Logger) *Scheduler {
	maxConcurrent := cfg.Snapshot().Scan.MaxConcurrentTasks
	if maxConcurrent <= 0 {
		maxConcurrent = 4
	}
	return &Scheduler{
		cfg:            cfg,
		store:          store,
		logger:         logger,
		tasks:          make(map[string]*Task),
		concurrencySem: make(chan struct{}, maxConcurrent),
	}
}

func (s *Scheduler) setSink(sink EventSink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sink = sink
}

// start 启动调度器。
func (s *Scheduler) start(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.parent, s.cancel = context.WithCancel(ctx)
	s.running = true
	s.mu.Unlock()
	// 调度循环：从优先级队列取任务，受并发信号量约束。
	go s.dispatchLoop()
	s.logger.Printf("调度器已启动, 最大并发任务=%d", cap(s.concurrencySem))
}

// stop 停止调度器，等待在途 worker 收尾。
func (s *Scheduler) stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

// dispatchLoop 调度主循环：持续从优先级队列取出任务并派发到 worker 协程。
func (s *Scheduler) dispatchLoop() {
	for {
		s.mu.Lock()
		if !s.running {
			s.mu.Unlock()
			return
		}
		if s.pq.Len() == 0 {
			s.mu.Unlock()
			// 队列为空时短暂休眠避免空转
			select {
			case <-s.parent.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		s.mu.Unlock()

		// 获取并发槽位（阻塞直到有空闲）
		select {
		case s.concurrencySem <- struct{}{}:
		case <-s.parent.Done():
			return
		}

		// 取出最高优先级任务
		s.mu.Lock()
		if s.pq.Len() == 0 {
			s.mu.Unlock()
			<-s.concurrencySem // 归还槽位
			continue
		}
		item := heap.Pop(&s.pq).(*pendingItem)
		s.mu.Unlock()

		s.wg.Add(1)
		go func(t *Task, mod Module) {
			defer s.wg.Done()
			defer func() { <-s.concurrencySem }()
			// 任务超时控制
			timeoutSec := s.cfg.Snapshot().Scan.TaskTimeoutSec
			if t.Options.TimeoutSec > 0 {
				timeoutSec = t.Options.TimeoutSec
			}
			ctx := s.parent
			var cancel context.CancelFunc
			if timeoutSec > 0 {
				ctx, cancel = context.WithTimeout(s.parent, time.Duration(timeoutSec)*time.Second)
				defer cancel()
			}
			runWorker(ctx, t, mod, s.store, s.sink)
		}(item.task, item.mod)
	}
}

// submit 投递任务到优先级队列。
func (s *Scheduler) submit(t *Task, mod Module) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return fmt.Errorf("调度器未运行")
	}
	if _, exists := s.tasks[t.ID]; exists {
		return fmt.Errorf("任务 %s 已存在", t.ID)
	}
	s.tasks[t.ID] = t
	s.nextSeq++
	heap.Push(&s.pq, &pendingItem{task: t, mod: mod, seq: s.nextSeq})
	if s.sink != nil {
		s.sink.OnTaskState(t.ID, StatePending, "")
	}
	return nil
}

// listTasks 返回所有任务快照。
func (s *Scheduler) listTasks() []*Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Task, 0, len(s.tasks))
	for _, t := range s.tasks {
		out = append(out, t)
	}
	return out
}

// getTask 返回指定任务。
func (s *Scheduler) getTask(id string) (*Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	return t, ok
}

// pause 暂停任务。
func (s *Scheduler) pause(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("任务不存在")
	}
	t.Pause()
	return nil
}

// resume 恢复任务：重新入队等待调度。
func (s *Scheduler) resume(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("任务不存在")
	}
	if t.State != StatePaused {
		return fmt.Errorf("任务非暂停态，无法恢复")
	}
	// 恢复需要对应的模块实例，这里从已注册模块中无法直接拿到；
	// 简化实现：resume 仅支持把状态改回 pending，模块在 worker 复用上需要上层重新提交。
	// 在当前垂直切片中，端口扫描任务是同步执行，暂停后由前端重新创建任务即可。
	t.SetState(StatePending)
	return nil
}

// terminate 终止任务。
func (s *Scheduler) terminate(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	if !ok {
		return fmt.Errorf("任务不存在")
	}
	t.Terminate()
	return nil
}
