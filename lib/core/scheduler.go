package core

import (
	"sync"
)

// Scheduler dispatches WorkUnits to a pool of Workers, bounded by
// Config.Concurrency. It owns one queue per Task and joins workers on Stop.
type Scheduler struct {
	mu       sync.Mutex
	queue    chan WorkUnit
	wg       sync.WaitGroup
	workers  []*Worker
	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewScheduler builds a worker pool for a task. The queue is buffered at
// 4×concurrency to smooth bursts; tune as needed.
func NewScheduler(task *Task) *Scheduler {
	conc := task.Config.Concurrency
	if conc <= 0 {
		conc = 8
	}
	queue := make(chan WorkUnit, conc*4)
	stopCh := make(chan struct{})
	s := &Scheduler{queue: queue, stopCh: stopCh}
	s.workers = make([]*Worker, conc)
	for i := 0; i < conc; i++ {
		w := NewWorker(i, queue, &s.wg, task, stopCh)
		s.workers[i] = w
		s.wg.Add(1)
		go w.Run()
	}
	return s
}

// Submit enqueues a work unit. Returns false if the scheduler is stopped.
func (s *Scheduler) Submit(u WorkUnit) bool {
	select {
	case <-s.stopCh:
		return false
	default:
	}
	select {
	case s.queue <- u:
		return true
	case <-s.stopCh:
		return false
	}
}

// Close signals no more units will be submitted and waits for workers.
func (s *Scheduler) Close() {
	s.stopOnce.Do(func() {
		close(s.queue)
		s.wg.Wait()
	})
}

// Stop cancels in-flight workers immediately (does not wait for queue drain).
func (s *Scheduler) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		close(s.queue)
		s.wg.Wait()
	})
}
