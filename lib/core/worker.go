package core

import (
	"context"
	"fmt"
	"sync"
)

// WorkUnit represents one piece of scan work (one target:port to scan,
// one POC to run, etc.). Implementations live in lib/modules/*.
type WorkUnit interface {
	ID() string
	Run(ctx context.Context, task *Task) error
}

// Worker pulls WorkUnits from a channel and runs them, writing results
// into the Task. Each worker has its own session state.
type Worker struct {
	id       int
	queue    <-chan WorkUnit
	wg       *sync.WaitGroup
	task     *Task
	stopCh   <-chan struct{}
}

// NewWorker creates a worker bound to a queue and wait-group.
func NewWorker(id int, queue <-chan WorkUnit, wg *sync.WaitGroup, task *Task, stopCh <-chan struct{}) *Worker {
	return &Worker{id: id, queue: queue, wg: wg, task: task, stopCh: stopCh}
}

// Run consumes units until the queue closes or the task is canceled.
// Panics inside a unit are recovered so one bad unit can't kill the worker.
func (w *Worker) Run() {
	defer w.wg.Done()
	for {
		select {
		case <-w.stopCh:
			return
		case <-w.task.CancelCh():
			return
		case unit, ok := <-w.queue:
			if !ok {
				return
			}
			w.runUnit(unit)
		}
	}
}

func (w *Worker) runUnit(unit WorkUnit) {
	defer func() {
		if r := recover(); r != nil {
			w.task.AddVulnerability(Vulnerability{
				ID:       unit.ID(),
				Name:     "worker-panic",
				Severity: SevInfo,
				Type:     "internal",
				Target:   unit.ID(),
				Evidence: fmt.Sprintf("panic: %v", r),
			})
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), w.task.Config.Timeout)
	defer cancel()

	if err := unit.Run(ctx, w.task); err != nil {
		// Non-fatal: log via a vuln entry of type "internal-error".
		w.task.AddVulnerability(Vulnerability{
			ID:       unit.ID(),
			Name:     "unit-error",
			Severity: SevInfo,
			Type:     "internal-error",
			Target:   unit.ID(),
			Evidence: err.Error(),
		})
	}
	w.task.UnitDone()
}
