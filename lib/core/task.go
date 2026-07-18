// Package core defines the scan engine's core types: Task, Result, Engine,
// Scheduler, and Worker. These are intentionally minimal but typed and wired.
package core

import (
	"sync"
	"sync/atomic"
	"time"
)

// TaskStatus represents the lifecycle state of a scan task.
type TaskStatus string

const (
	StatusPending   TaskStatus = "pending"
	StatusRunning   TaskStatus = "running"
	StatusPaused    TaskStatus = "paused"
	StatusCompleted TaskStatus = "completed"
	StatusFailed    TaskStatus = "failed"
	StatusCanceled  TaskStatus = "canceled"
)

// ScanConfig holds runtime parameters for a task.
type ScanConfig struct {
	Concurrency int           `json:"concurrency"`
	Timeout     time.Duration `json:"timeout"`
	Retries     int           `json:"retries"`
	Ports       []int         `json:"ports"`
	// Modules controls which discovery/detection modules run.
	Modules []string `json:"modules"`
}

// Task encapsulates the full lifecycle of one scan.
type Task struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Targets   []string      `json:"targets"` // IPs, CIDRs, or URLs
	Config    ScanConfig    `json:"config"`
	Status    TaskStatus    `json:"status"`
	Progress  float64       `json:"progress"` // 0..1
	CreatedAt time.Time     `json:"created_at"`
	StartedAt time.Time     `json:"started_at"`
	EndedAt   time.Time     `json:"ended_at"`
	Error     string        `json:"error,omitempty"`

	// Result is the aggregated output. Guarded by mu.
	mu     sync.Mutex
	Result *Result

	// counters
	totalUnits  int64
	doneUnits   int64
	cancelCh    chan struct{}
	cancelOnce  sync.Once
	completedCh chan struct{}
}

// NewTask creates a Task with a Result ready and a cancel channel.
func NewTask(id, name string, targets []string, cfg ScanConfig) *Task {
	return &Task{
		ID:           id,
		Name:         name,
		Targets:      targets,
		Config:       cfg,
		Status:       StatusPending,
		CreatedAt:    time.Now(),
		Result:       NewResult(),
		cancelCh:     make(chan struct{}),
		completedCh:  make(chan struct{}),
	}
}

// Cancel signals the task to stop. Safe to call multiple times.
func (t *Task) Cancel() {
	t.cancelOnce.Do(func() {
		close(t.cancelCh)
		t.mu.Lock()
		t.Status = StatusCanceled
		t.mu.Unlock()
	})
}

// Canceled returns whether Cancel was called.
func (t *Task) Canceled() bool {
	select {
	case <-t.cancelCh:
		return true
	default:
		return false
	}
}

// CancelCh exposes the cancel channel for select-based shutdown in workers.
func (t *Task) CancelCh() <-chan struct{} { return t.cancelCh }

// AddVulnerability appends a finding to the task result (thread-safe).
func (t *Task) AddVulnerability(v Vulnerability) {
	t.mu.Lock()
	t.Result.AddVulnerability(v)
	t.mu.Unlock()
}

// AddAsset appends a discovered asset (thread-safe).
func (t *Task) AddAsset(a Asset) {
	t.mu.Lock()
	t.Result.AddAsset(a)
	t.mu.Unlock()
}

// SetTotal records the total number of work units (for progress).
func (t *Task) SetTotal(n int) { atomic.StoreInt64(&t.totalUnits, int64(n)) }

// UnitDone increments completed work units and refreshes Progress.
func (t *Task) UnitDone() {
	done := atomic.AddInt64(&t.doneUnits, 1)
	total := atomic.LoadInt64(&t.totalUnits)
	if total > 0 {
		p := float64(done) / float64(total)
		if p > 1 {
			p = 1
		}
		t.mu.Lock()
		t.Progress = p
		t.mu.Unlock()
	}
}

// Snapshot returns a consistent copy of progress + status (thread-safe).
func (t *Task) Snapshot() (status TaskStatus, progress float64, vulns int, assets int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Status, t.Progress, len(t.Result.Vulnerabilities), len(t.Result.Assets)
}

// MarkCompleted finalises the task as completed (or failed if err != "").
func (t *Task) MarkCompleted(err string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.EndedAt = time.Now()
	if err != "" {
		t.Status = StatusFailed
		t.Error = err
	} else {
		t.Status = StatusCompleted
	}
}
