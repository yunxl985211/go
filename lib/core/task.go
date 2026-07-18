// Package core 文件 task.go：扫描任务结构体定义。
//
// 主要职责：
//   - 扫描任务完整生命周期管理
//   - 序列化反序列化、断点续传与状态持久化（内存级）
package core

import "encoding/json"

// TaskStatus 表示任务生命周期状态。
type TaskStatus int

const (
	// TaskPending 待执行。
	TaskPending TaskStatus = iota
	// TaskRunning 执行中。
	TaskRunning
	// TaskPaused 已暂停。
	TaskPaused
	// TaskCompleted 已完成。
	TaskCompleted
	// TaskFailed 已失败。
	TaskFailed
)

// Task 表示一次扫描任务，封装目标、配置、状态与结果。
type Task struct {
	ID     string
	Target string
	Status TaskStatus
	Config TaskConfig
}

// TaskConfig 封装扫描任务运行时配置。
type TaskConfig struct {
	Template    string
	Concurrency int
	Timeout     int
	Retries     int
}

// TargetInfo 描述扫描目标的元信息。
type TargetInfo struct {
	Host    string
	Port    int
	Scheme  string
	Service string
}

// NewTask 根据目标与配置构造一个新的任务实例。
func NewTask(target string, cfg TaskConfig) *Task {
	return &Task{
		Target: target,
		Status: TaskPending,
		Config: cfg,
	}
}

// Serialize 将任务序列化为 JSON 字节流，用于断点续传。
func (t *Task) Serialize() ([]byte, error) {
	return json.Marshal(t)
}

// DeserializeTask 从 JSON 字节流反序列化出任务实例。
func DeserializeTask(data []byte) (*Task, error) {
	var t Task
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
