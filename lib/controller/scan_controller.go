// Package controller 中的 scan_controller.go 文件实现扫描业务控制器。
// 封装扫描任务的创建、启动、暂停、终止、进度查询等操作，
// 校验任务参数合法性，调用核心引擎执行扫描，维护任务生命周期。
package controller

import (
	"context"
	"sync"
	"time"

	"gosm/lib/core"
)

// ScanTaskStatus 表示扫描任务运行状态。
type ScanTaskStatus string

const (
	// ScanStatusPending 待启动。
	ScanStatusPending ScanTaskStatus = "pending"
	// ScanStatusRunning 运行中。
	ScanStatusRunning ScanTaskStatus = "running"
	// ScanStatusPaused 已暂停。
	ScanStatusPaused ScanTaskStatus = "paused"
	// ScanStatusDone 已完成。
	ScanStatusDone ScanTaskStatus = "done"
	// ScanStatusFailed 失败。
	ScanStatusFailed ScanTaskStatus = "failed"
	// ScanStatusStopped 已终止。
	ScanStatusStopped ScanTaskStatus = "stopped"
)

// ScanTask 表示一次扫描任务。
type ScanTask struct {
	ID          string             // 任务 ID
	Name        string             // 任务名称
	Targets     []string           // 目标列表
	Template    string             // 扫描模板：quick_scan/full_scan/web_deep
	Modules     []string           // 启用模块
	Concurrency int                // 并发数
	Timeout     time.Duration      // 单任务超时
	Status      ScanTaskStatus     // 当前状态
	Progress    float64            // 进度百分比 0-100
	CreatedAt   time.Time          // 创建时间
	StartedAt   time.Time          // 启动时间
	FinishedAt  time.Time          // 结束时间
	cancel      context.CancelFunc // 取消函数
	pauseCh     chan struct{}      // 暂停信号通道
	resumeCh    chan struct{}      // 恢复信号通道
}

// ScanTaskStats 任务实时统计。
type ScanTaskStats struct {
	HostsFound   int // 发现主机数
	PortsOpen    int // 开放端口数
	VulnsFound   int // 发现漏洞数
	RequestsSent int // 已发送请求数
}

// ScanController 扫描业务控制器。
type ScanController struct {
	engine *core.Engine         // 核心引擎
	tasks  map[string]*ScanTask // 任务表
	mu     sync.RWMutex         // 保护 tasks 的读写锁
}

// NewScanController 创建扫描业务控制器实例。
func NewScanController(engine *core.Engine) *ScanController {
	// TODO: 初始化 ScanController 与 tasks map
	return nil
}

// Create 创建扫描任务（不立即启动），返回任务 ID。
func (c *ScanController) Create(name string, targets, modules []string, template string, concurrency int, timeout time.Duration) (string, error) {
	// TODO: 校验参数合法性，生成任务 ID，
	//  构造 ScanTask 写入 tasks 表，返回 ID
	return "", nil
}

// Start 启动指定扫描任务。
func (c *ScanController) Start(taskID string) error {
	// TODO: 校验任务状态为 pending，
	//  调用 engine 执行扫描，更新状态为 running
	return nil
}

// Pause 暂停指定扫描任务。
func (c *ScanController) Pause(taskID string) error {
	// TODO: 向 pauseCh 发送信号，更新状态为 paused
	return nil
}

// Resume 恢复已暂停的扫描任务。
func (c *ScanController) Resume(taskID string) error {
	// TODO: 向 resumeCh 发送信号，更新状态为 running
	return nil
}

// Stop 终止指定扫描任务。
func (c *ScanController) Stop(taskID string) error {
	// TODO: 调用 cancel 函数，更新状态为 stopped
	return nil
}

// Status 查询指定扫描任务的实时进度与统计。
func (c *ScanController) Status(taskID string) (*ScanTask, *ScanTaskStats, error) {
	// TODO: 加读锁返回任务状态与统计
	return nil, nil, nil
}

// List 返回所有扫描任务列表。
func (c *ScanController) List() []*ScanTask {
	// TODO: 加读锁返回任务列表
	return nil
}

// Validate 校验扫描任务参数合法性。
func (c *ScanController) Validate(task *ScanTask) error {
	// TODO: 校验 targets 非空、modules 合法、
	//  concurrency 范围合理、timeout 大于 0
	return nil
}

// Remove 从任务表中移除指定任务（仅允许在 done/failed/stopped 状态下）。
func (c *ScanController) Remove(taskID string) error {
	// TODO: 校验状态，从 tasks 中删除
	return nil
}
