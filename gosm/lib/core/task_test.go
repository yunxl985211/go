package core

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestTask_NewTask(t *testing.T) {
	task := NewTask([]string{"192.168.1.1"}, "quick_scan")
	assert.NotEmpty(t, task.ID)
	assert.Equal(t, TaskStatusPending, task.Status)
	assert.Equal(t, "quick_scan", task.Template)
	assert.Len(t, task.Targets, 1)
}

func TestTask_StateMachine(t *testing.T) {
	task := NewTask([]string{"192.168.1.1"}, "quick_scan")

	// pending -> running
	err := task.Transition(TaskStatusRunning)
	assert.NoError(t, err)
	assert.Equal(t, TaskStatusRunning, task.Status)

	// running -> paused
	err = task.Transition(TaskStatusPaused)
	assert.NoError(t, err)

	// paused -> running
	err = task.Transition(TaskStatusRunning)
	assert.NoError(t, err)

	// running -> completed
	err = task.Transition(TaskStatusCompleted)
	assert.NoError(t, err)

	// completed -> running (非法)
	err = task.Transition(TaskStatusRunning)
	assert.Error(t, err)
}

func TestTask_InvalidTransition(t *testing.T) {
	task := NewTask([]string{"192.168.1.1"}, "quick_scan")
	task.Status = TaskStatusCompleted

	err := task.Transition(TaskStatusRunning)
	assert.Error(t, err)
	assert.Equal(t, TaskStatusCompleted, task.Status)
}

func TestTask_Progress(t *testing.T) {
	task := NewTask([]string{"192.168.1.1"}, "quick_scan")
	task.UpdateProgress(50)
	assert.Equal(t, 50, task.Progress)
	task.UpdateProgress(100)
	assert.Equal(t, 100, task.Progress)
}

func TestTask_Duration(t *testing.T) {
	task := NewTask([]string{"192.168.1.1"}, "quick_scan")
	task.StartedAt = time.Now().Add(-1 * time.Minute)
	task.FinishedAt = time.Now()
	d := task.Duration()
	assert.True(t, d > 0)
}
