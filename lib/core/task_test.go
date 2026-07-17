package core

import (
	"testing"
	"time"
)

// TestTaskStateMachine 验证任务状态机切换
func TestTaskStateMachine(t *testing.T) {
	task := NewTask("test", TaskOptions{
		Targets: []string{"127.0.0.1"},
		Type:    TaskTypeVulnWeb,
	}, PriorityNormal)

	if task.GetState() != TaskStatePending {
		t.Fatalf("expected pending, got %s", task.GetState())
	}
	if task.Options.Concurrency != 50 {
		t.Errorf("expected default concurrency 50, got %d", task.Options.Concurrency)
	}
	if task.Options.Timeout != 10*time.Second {
		t.Errorf("expected default timeout 10s, got %s", task.Options.Timeout)
	}

	// pending -> running
	task.SetState(TaskStateRunning)
	if task.GetState() != TaskStateRunning {
		t.Fatalf("expected running, got %s", task.GetState())
	}

	// running -> paused -> running
	if err := task.Pause(); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if task.GetState() != TaskStatePaused {
		t.Fatalf("expected paused, got %s", task.GetState())
	}
	if err := task.Resume(); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if task.GetState() != TaskStateRunning {
		t.Fatalf("expected running, got %s", task.GetState())
	}

	// running -> completed
	task.Complete()
	if task.GetState() != TaskStateCompleted {
		t.Fatalf("expected completed, got %s", task.GetState())
	}
}

// TestTaskWaitPausePoint 验证暂停点等待逻辑
func TestTaskWaitPausePoint(t *testing.T) {
	task := NewTask("test", TaskOptions{
		Targets: []string{"127.0.0.1"},
		Type:    TaskTypeVulnWeb,
	}, PriorityNormal)
	task.SetState(TaskStateRunning)

	// 不暂停时直接通过
	if err := task.WaitPausePoint(); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}

	// 暂停后应在 WaitPausePoint 阻塞
	if err := task.Pause(); err != nil {
		t.Fatalf("pause: %v", err)
	}

	done := make(chan struct{})
	go func() {
		_ = task.WaitPausePoint()
		close(done)
	}()

	// 触发恢复
	time.Sleep(50 * time.Millisecond)
	if err := task.Resume(); err != nil {
		t.Fatalf("resume: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WaitPausePoint did not return after resume")
	}
}

// TestTaskTerminate 验证任务终止
func TestTaskTerminate(t *testing.T) {
	task := NewTask("test", TaskOptions{
		Targets: []string{"127.0.0.1"},
		Type:    TaskTypeVulnWeb,
	}, PriorityNormal)
	task.SetState(TaskStateRunning)

	task.Terminate()
	if task.GetState() != TaskStateTerminated {
		t.Fatalf("expected terminated, got %s", task.GetState())
	}
	if task.Context().Err() == nil {
		t.Fatal("expected ctx cancelled")
	}
}

// TestTaskProgress 验证任务进度
func TestTaskProgress(t *testing.T) {
	task := NewTask("test", TaskOptions{}, PriorityNormal)
	task.SetState(TaskStateRunning)

	task.Progress.Total.Store(100)
	task.Progress.Done.Store(50)
	task.Progress.Success.Store(10)

	if p := task.Progress.Percent(); p != 50 {
		t.Errorf("expected 50%%, got %f", p)
	}
	snap := task.Snapshot()
	if snap.Progress != 50 {
		t.Errorf("snapshot progress: expected 50, got %f", snap.Progress)
	}
	if snap.Done != 50 || snap.Total != 100 || snap.Success != 10 {
		t.Errorf("snapshot counts mismatch: %+v", snap)
	}
}
