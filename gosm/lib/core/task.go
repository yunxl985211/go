// Package core: task.go 扫描任务结构体与状态机。
package core

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// TaskStatus 任务状态
type TaskStatus string

const (
	TaskStatusPending   TaskStatus = "pending"
	TaskStatusRunning   TaskStatus = "running"
	TaskStatusPaused    TaskStatus = "paused"
	TaskStatusCompleted TaskStatus = "completed"
	TaskStatusStopped   TaskStatus = "stopped"
	TaskStatusFailed    TaskStatus = "failed"
)

// Task 扫描任务
type Task struct {
	ID         string      `json:"id"`
	Targets    []string    `json:"targets"`
	Template   string      `json:"template"`
	Options    map[string]any `json:"options"`
	Status     TaskStatus  `json:"status"`
	Progress   int         `json:"progress"` // 0-100
	CreatedAt  time.Time   `json:"createdAt"`
	StartedAt  time.Time   `json:"startedAt"`
	FinishedAt time.Time   `json:"finishedAt"`
	Error      string      `json:"error,omitempty"`
	Phase      string      `json:"phase"` // 当前阶段名称
}

// NewTask 创建新任务
func NewTask(targets []string, template string) *Task {
	return &Task{
		ID:        uuid.NewString(),
		Targets:   targets,
		Template:  template,
		Status:    TaskStatusPending,
		Progress:  0,
		CreatedAt: time.Now(),
		Options:   make(map[string]any),
	}
}

// allowedTransitions 定义允许的状态转换
var allowedTransitions = map[TaskStatus][]TaskStatus{
	TaskStatusPending:   {TaskStatusRunning, TaskStatusStopped},
	TaskStatusRunning:   {TaskStatusPaused, TaskStatusCompleted, TaskStatusStopped, TaskStatusFailed},
	TaskStatusPaused:    {TaskStatusRunning, TaskStatusStopped},
	TaskStatusCompleted: {}, // 终态
	TaskStatusStopped:   {}, // 终态
	TaskStatusFailed:    {}, // 终态
}

// Transition 状态转换，非法转换返回错误
func (t *Task) Transition(target TaskStatus) error {
	allowed, ok := allowedTransitions[t.Status]
	if !ok {
		return fmt.Errorf("unknown current status: %s", t.Status)
	}
	for _, s := range allowed {
		if s == target {
			t.Status = target
			now := time.Now()
			if target == TaskStatusRunning && t.StartedAt.IsZero() {
				t.StartedAt = now
			}
			if target == TaskStatusCompleted || target == TaskStatusStopped || target == TaskStatusFailed {
				t.FinishedAt = now
			}
			return nil
		}
	}
	return fmt.Errorf("invalid transition: %s -> %s", t.Status, target)
}

// UpdateProgress 更新进度
func (t *Task) UpdateProgress(p int) {
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	t.Progress = p
}

// SetPhase 设置当前阶段
func (t *Task) SetPhase(phase string) {
	t.Phase = phase
}

// SetError 设置错误信息
func (t *Task) SetError(err error) {
	t.Error = err.Error()
}

// Duration 返回任务持续时间
func (t *Task) Duration() time.Duration {
	if t.StartedAt.IsZero() {
		return 0
	}
	end := t.FinishedAt
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(t.StartedAt)
}

// IsFinished 是否已结束
func (t *Task) IsFinished() bool {
	return t.Status == TaskStatusCompleted || t.Status == TaskStatusStopped || t.Status == TaskStatusFailed
}
