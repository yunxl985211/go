// scheduler.go 提供任务调度器 Scheduler,基于带缓冲 channel 充当
// 并发信号量以控制最大并发数,并通过 sync.WaitGroup 跟踪所有已提交任务。
// 支持任务提交、等待完成、超时控制与上下文取消;所有方法协程安全。
//
// Scheduler 不依赖 golang.org/x/sync/semaphore,仅使用标准库,
// 避免向 go.mod 引入额外依赖。
package scanner

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Scheduler 是无影扫描器的任务调度器,通过信号量控制最大并发数,
// 通过 WaitGroup 跟踪所有已提交任务,支持超时与上下文取消。
// 所有方法协程安全;一个 Scheduler 实例只能 Wait 一次。
type Scheduler struct {
	mu      sync.Mutex
	sem     chan struct{} // 信号量,容量 = maxConcurrency
	wg      sync.WaitGroup
	maxConc int
	timeout time.Duration
	ctx     context.Context
	cancel  context.CancelFunc
	closed  bool
}

// NewScheduler 创建一个新的调度器。
// maxConcurrency<=0 时按 1 处理。
// timeout<=0 表示不启用调度器级超时(仅受 ctx 控制)。
// ctx 用于在 Wait/超时时取消未执行的任务;为 nil 时使用 context.Background()。
func NewScheduler(maxConcurrency int, timeout time.Duration, ctx context.Context) *Scheduler {
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithCancel(ctx)
	return &Scheduler{
		sem:     make(chan struct{}, maxConcurrency),
		maxConc: maxConcurrency,
		timeout: timeout,
		ctx:     cctx,
		cancel:  cancel,
	}
}

// Submit 提交一个任务到调度器。任务会异步执行,受最大并发数限制。
// 调度器已 Wait 过或上下文已取消时返回错误。
// task 为 nil 时返回错误。
// 任务执行期间发生的 panic 会被捕获以避免影响 WaitGroup 计数,
// 但不会向上传播。
func (s *Scheduler) Submit(task func()) error {
	if task == nil {
		return errors.New("scheduler: nil task")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("scheduler: already closed")
	}
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return s.ctx.Err()
	}
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		// 抢占信号量,响应取消。
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-s.ctx.Done():
			return
		}
		// 捕获任务 panic,避免影响 wg 计数与其他任务。
		defer func() {
			_ = recover()
		}()
		task()
	}()
	return nil
}

// Wait 阻塞等待所有已提交任务完成,或调度器级超时/上下文取消。
// 返回 nil 表示所有任务完成;返回 context.DeadlineExceeded 表示
// 调度器级超时触发(此时会取消未执行的任务);返回 ctx.Err() 表示
// 外部上下文取消。
// 调用 Wait 后调度器进入关闭状态,无法再 Submit。
// 一个 Scheduler 实例只能 Wait 一次,重复调用返回错误。
func (s *Scheduler) Wait() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("scheduler: already closed")
	}
	s.closed = true
	var timerC <-chan time.Time
	if s.timeout > 0 {
		timer := time.NewTimer(s.timeout)
		timerC = timer.C
		defer timer.Stop()
	}
	s.mu.Unlock()

	doneC := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(doneC)
	}()
	select {
	case <-doneC:
		return nil
	case <-timerC:
		s.cancel()
		// 等待已运行任务完成,避免泄漏。
		<-doneC
		return context.DeadlineExceeded
	case <-s.ctx.Done():
		// 等待已运行任务完成,避免泄漏。
		<-doneC
		return s.ctx.Err()
	}
}

// MaxConcurrency 返回调度器最大并发数。
func (s *Scheduler) MaxConcurrency() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxConc
}

// Context 返回调度器内部的取消上下文。
// 调用方可以通过返回值的 Done() 感知调度器是否被取消或超时。
// 注意:外部不应主动调用其 CancelFunc,应使用 Wait 等待自然结束。
func (s *Scheduler) Context() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx
}
