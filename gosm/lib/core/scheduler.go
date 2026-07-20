// Package core: scheduler.go 任务调度器：基于 Goroutine 池的并发任务执行。
// 支持暂停/恢复/停止，控制并发数（默认 50）。
package core

import (
	"context"
	"sync"
	"sync/atomic"
)

// Job 任务单元
type Job struct {
	ID      string
	TaskID  string
	Phase   string
	RunFunc func(ctx context.Context) error
}

// Scheduler 任务调度器
type Scheduler struct {
	mu          sync.Mutex
	jobQueue    chan Job
	workerPool  chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	concurrency int
	paused      atomic.Bool
	pauseCh     chan struct{}
	logger      *MemoryLogger
	taskUpdate  func(taskID string, progress int, phase string)
	running     atomic.Int32
}

// NewScheduler 创建调度器
func NewScheduler(concurrency int, logger *MemoryLogger) *Scheduler {
	if concurrency <= 0 {
		concurrency = 50
	}
	return &Scheduler{
		jobQueue:    make(chan Job, 1000),
		workerPool:  make(chan struct{}, concurrency),
		concurrency: concurrency,
		pauseCh:     make(chan struct{}, 1),
		logger:      logger,
	}
}

// Start 启动调度器
func (s *Scheduler) Start() {
	s.ctx, s.cancel = context.WithCancel(context.Background())
	for i := 0; i < s.concurrency; i++ {
		s.workerPool <- struct{}{}
	}
	go s.dispatch()
}

// dispatch 分发任务到 worker
func (s *Scheduler) dispatch() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case job, ok := <-s.jobQueue:
			if !ok {
				return
			}
			// 等待暂停恢复
			if s.paused.Load() {
				<-s.pauseCh
			}
			// 获取 worker 槽位
			select {
			case <-s.ctx.Done():
				return
			case <-s.workerPool:
				s.wg.Add(1)
				s.running.Add(1)
				go s.runJob(job)
			}
		}
	}
}

// runJob 执行单个任务
func (s *Scheduler) runJob(job Job) {
	defer func() {
		s.wg.Done()
		s.running.Add(-1)
		s.workerPool <- struct{}{}
		if r := recover(); r != nil {
			if s.logger != nil {
				s.logger.Errorf("job %s panicked: %v", job.ID, r)
			}
		}
	}()

	if s.logger != nil {
		s.logger.Debugf("running job %s (task=%s, phase=%s)", job.ID, job.TaskID, job.Phase)
	}
	if job.RunFunc != nil {
		if err := job.RunFunc(s.ctx); err != nil {
			if s.logger != nil {
				s.logger.Warnf("job %s failed: %v", job.ID, err)
			}
		}
	}
}

// Submit 提交任务到队列
func (s *Scheduler) Submit(job Job) {
	s.jobQueue <- job
}

// Pause 暂停调度
func (s *Scheduler) Pause() {
	s.paused.Store(true)
}

// Resume 恢复调度
func (s *Scheduler) Resume() {
	if s.paused.Load() {
		s.paused.Store(false)
		select {
		case s.pauseCh <- struct{}{}:
		default:
		}
	}
}

// Stop 停止调度
func (s *Scheduler) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

// SetTaskUpdateCallback 设置任务进度更新回调
func (s *Scheduler) SetTaskUpdateCallback(cb func(taskID string, progress int, phase string)) {
	s.taskUpdate = cb
}

// RunningJobs 返回正在运行的 job 数
func (s *Scheduler) RunningJobs() int {
	return int(s.running.Load())
}

// Concurrency 返回并发度
func (s *Scheduler) Concurrency() int {
	return s.concurrency
}
