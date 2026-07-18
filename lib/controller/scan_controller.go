// Package controller 文件 scan_controller.go：扫描业务控制器。
//
// 主要职责：
//   - 扫描任务的创建、启动、暂停、恢复、终止
//   - 任务进度查询与任务列表
//   - 参数合法性校验，调用核心引擎执行扫描
package controller

import (
	"gosm/lib/config"
	"gosm/lib/core"
)

// TaskSummary 是扫描任务摘要信息。
type TaskSummary struct {
	TaskID   string  `json:"task_id"`
	Target   string  `json:"target"`
	Template string  `json:"template"`
	Status   string  `json:"status"`
	Progress float64 `json:"progress"`
}

// ScanController 是扫描业务控制器，负责任务生命周期管理与核心引擎调用。
type ScanController struct {
	engine *core.Engine
	cfg    *config.Config
}

// NewScanController 创建扫描业务控制器实例。
func NewScanController(engine *core.Engine, cfg *config.Config) *ScanController {
	return &ScanController{
		engine: engine,
		cfg:    cfg,
	}
}

// CreateTask 创建扫描任务并返回任务 ID。
func (s *ScanController) CreateTask(target string, template string) (string, error) {
	// 骨架实现：后续校验参数并生成任务 ID 提交引擎
	return "", nil
}

// StartTask 启动指定任务。
func (s *ScanController) StartTask(taskID string) error {
	// 骨架实现：后续调用引擎启动任务
	return nil
}

// PauseTask 暂停指定任务。
func (s *ScanController) PauseTask(taskID string) error {
	// 骨架实现：后续调用引擎暂停任务
	return nil
}

// ResumeTask 恢复已暂停的任务。
func (s *ScanController) ResumeTask(taskID string) error {
	// 骨架实现：后续调用引擎恢复任务
	return nil
}

// StopTask 终止指定任务。
func (s *ScanController) StopTask(taskID string) error {
	// 骨架实现：后续调用引擎终止任务
	return nil
}

// GetProgress 查询指定任务的进度（0-1）。
func (s *ScanController) GetProgress(taskID string) (float64, error) {
	// 骨架实现：后续从引擎查询任务进度
	return 0, nil
}

// ListTasks 列出所有任务摘要。
func (s *ScanController) ListTasks() []TaskSummary {
	// 骨架实现：后续从引擎聚合任务列表
	return nil
}
