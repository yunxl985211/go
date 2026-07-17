// Package core 是 Gosm 工具的核心引擎层，实现扫描调度、HTTP 引擎、
// 任务管理、结果处理、Burp 联动等底层核心能力，是整个工具的运行心脏。
package core

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Version 当前工具版本号
const Version = "1.0.0"

// BuildTime 构建时间，由构建脚本通过 -ldflags 注入
var BuildTime = "unknown"

// GoVersion 编译时使用的 Go 版本
const GoVersion = "1.22+"

// TaskState 任务状态枚举，定义任务全状态流转
type TaskState int32

const (
	// TaskStatePending 待执行：任务已创建，等待调度器分发
	TaskStatePending TaskState = iota
	// TaskStateRunning 运行中：任务已被 worker 取出并执行
	TaskStateRunning
	// TaskStatePaused 已暂停：用户主动暂停，等待恢复
	TaskStatePaused
	// TaskStateCompleted 已完成：任务正常执行结束
	TaskStateCompleted
	// TaskStateTerminated 已终止：用户主动终止或异常退出
	TaskStateTerminated
	// TaskStateFailed 失败：任务执行过程中发生不可恢复错误
	TaskStateFailed
)

// String 返回任务状态的可读字符串
func (s TaskState) String() string {
	switch s {
	case TaskStatePending:
		return "pending"
	case TaskStateRunning:
		return "running"
	case TaskStatePaused:
		return "paused"
	case TaskStateCompleted:
		return "completed"
	case TaskStateTerminated:
		return "terminated"
	case TaskStateFailed:
		return "failed"
	default:
		return fmt.Sprintf("unknown(%d)", int32(s))
	}
}

// TaskType 任务类型，对应不同业务模块
type TaskType string

const (
	TaskTypeAssetDiscovery TaskType = "asset_discovery" // 资产发现
	TaskTypeVulnSys        TaskType = "vuln_sys"        // 系统漏洞扫描
	TaskTypeVulnWeb        TaskType = "vuln_web"        // Web 漏洞扫描
	TaskTypeBrute          TaskType = "brute"           // 暴力破解
	TaskTypeDatabase       TaskType = "database"        // 数据库安全检测
	TaskTypeContainer      TaskType = "container"       // 容器安全
	TaskTypeCompliance     TaskType = "compliance"      // 合规审计
	TaskTypePassive        TaskType = "passive"         // 被动扫描
)

// ScanMode 扫描模式
type ScanMode string

const (
	ScanModeActive  ScanMode = "active"  // 主动扫描
	ScanModePassive ScanMode = "passive" // 被动扫描
)

// TaskPriority 任务优先级，数值越大优先级越高
type TaskPriority int32

const (
	PriorityLow    TaskPriority = 1
	PriorityNormal TaskPriority = 5
	PriorityHigh   TaskPriority = 10
	PriorityUrgent TaskPriority = 20
)

// TaskOptions 任务执行参数，由用户在创建任务时指定
type TaskOptions struct {
	// Targets 扫描目标列表，支持 IP、IP 段、域名、URL 等多种格式
	Targets []string
	// Ports 端口范围，如 "1-65535"、"80,443,8080"、"" 表示默认
	Ports string
	// Mode 扫描模式：主动 / 被动
	Mode ScanMode
	// Type 任务类型
	Type TaskType
	// Template 扫描模板名称，对应 data/scan_templates 下的模板
	Template string
	// Concurrency 并发数，0 表示使用全局默认值
	Concurrency int
	// Timeout 单个探测请求的超时时间
	Timeout time.Duration
	// Retry 失败重试次数
	Retry int
	// Depth 爬虫深度（Web 扫描用）
	Depth int
	// EnableWAFBypass 是否启用 WAF 绕过
	EnableWAFBypass bool
	// ProxyChain 代理链配置，支持多级代理
	ProxyChain []string
	// Plugins 指定加载的插件名列表，为空表示加载全部
	Plugins []string
	// ExcludePatterns 排除的 URL/参数模式
	ExcludePatterns []string
	// Extra 扩展参数，业务模块可自行解析
	Extra map[string]any
}

// TaskProgress 任务进度统计
type TaskProgress struct {
	Total     atomic.Int64 // 总探测数
	Done      atomic.Int64 // 已完成数
	Success   atomic.Int64 // 命中漏洞数
	Failed    atomic.Int64 // 失败数
	Skipped   atomic.Int64 // 跳过数
	StartTime atomic.Int64 // 开始时间 unixnano
	EndTime   atomic.Int64 // 结束时间 unixnano
}

// Percent 返回进度百分比 [0,100]
func (p *TaskProgress) Percent() float64 {
	total := p.Total.Load()
	if total <= 0 {
		return 0
	}
	return float64(p.Done.Load()) / float64(total) * 100
}

// Elapsed 返回已耗时
func (p *TaskProgress) Elapsed() time.Duration {
	start := p.StartTime.Load()
	if start == 0 {
		return 0
	}
	end := p.EndTime.Load()
	if end == 0 {
		end = time.Now().UnixNano()
	}
	return time.Duration(end - start)
}

// Task 扫描任务结构体，封装任务参数、状态、生命周期、进度管理逻辑
type Task struct {
	ID        string
	Name      string
	Options   TaskOptions
	State     atomic.Int32 // TaskState
	Priority  TaskPriority
	Progress  TaskProgress
	CreatedAt time.Time
	UpdatedAt time.Time
	Error     string

	// 任务级控制
	ctx       context.Context
	cancel    context.CancelFunc
	pauseCh   chan struct{}
	resumeCh  chan struct{}
	doneCh    chan struct{}
	mu        sync.RWMutex
	resultIDs []string // 关联的结果 ID 列表
	parentID  string   // 父任务 ID（子任务用）
}

// NewTask 创建新任务，初始化默认状态
func NewTask(name string, opts TaskOptions, priority TaskPriority) *Task {
	if priority == 0 {
		priority = PriorityNormal
	}
	if opts.Mode == "" {
		opts.Mode = ScanModeActive
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Concurrency == 0 {
		opts.Concurrency = 50
	}
	if opts.Retry == 0 {
		opts.Retry = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Task{
		ID:        generateTaskID(),
		Name:      name,
		Options:   opts,
		Priority:  priority,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
		ctx:       ctx,
		cancel:    cancel,
		pauseCh:   make(chan struct{}, 1),
		resumeCh:  make(chan struct{}, 1),
		doneCh:    make(chan struct{}),
	}
	t.SetState(TaskStatePending)
	return t
}

// NewSubTask 基于父任务创建子任务
func NewSubTask(parent *Task, name string, opts TaskOptions) *Task {
	sub := NewTask(name, opts, parent.Priority)
	sub.parentID = parent.ID
	return sub
}

// Context 返回任务上下文，worker 应监听此 ctx 以响应取消
func (t *Task) Context() context.Context {
	return t.ctx
}

// GetState 获取当前任务状态
func (t *Task) GetState() TaskState {
	return TaskState(t.State.Load())
}

// SetState 设置任务状态并更新时间
func (t *Task) SetState(s TaskState) {
	t.State.Store(int32(s))
	t.mu.Lock()
	t.UpdatedAt = time.Now()
	if s == TaskStateRunning && t.Progress.StartTime.Load() == 0 {
		t.Progress.StartTime.Store(time.Now().UnixNano())
	}
	if s == TaskStateCompleted || s == TaskStateTerminated || s == TaskStateFailed {
		t.Progress.EndTime.Store(time.Now().UnixNano())
	}
	t.mu.Unlock()
}

// Pause 暂停任务
func (t *Task) Pause() error {
	if t.GetState() != TaskStateRunning {
		return fmt.Errorf("task %s state %s, cannot pause", t.ID, t.GetState())
	}
	select {
	case t.pauseCh <- struct{}{}:
	default:
	}
	t.SetState(TaskStatePaused)
	return nil
}

// Resume 恢复任务
func (t *Task) Resume() error {
	if t.GetState() != TaskStatePaused {
		return fmt.Errorf("task %s state %s, cannot resume", t.ID, t.GetState())
	}
	select {
	case t.resumeCh <- struct{}{}:
	default:
	}
	t.SetState(TaskStateRunning)
	return nil
}

// Terminate 终止任务
func (t *Task) Terminate() {
	t.cancel()
	t.SetState(TaskStateTerminated)
}

// Fail 标记任务失败并记录错误信息
func (t *Task) Fail(err error) {
	t.mu.Lock()
	t.Error = err.Error()
	t.mu.Unlock()
	t.cancel()
	t.SetState(TaskStateFailed)
}

// Complete 完成任务
func (t *Task) Complete() {
	t.SetState(TaskStateCompleted)
	close(t.doneCh)
}

// WaitPausePoint 在任务执行的关键路径调用，处理暂停/恢复/取消
// 返回 ctx.Err() 表示任务已被取消
func (t *Task) WaitPausePoint() error {
	for {
		select {
		case <-t.ctx.Done():
			return t.ctx.Err()
		case <-t.pauseCh:
			// 进入暂停状态，等待恢复或取消
			t.SetState(TaskStatePaused)
			select {
			case <-t.ctx.Done():
				return t.ctx.Err()
			case <-t.resumeCh:
				t.SetState(TaskStateRunning)
				continue
			}
		default:
			return nil
		}
	}
}

// AddResult 关联一个结果 ID 到任务
func (t *Task) AddResult(resultID string) {
	t.mu.Lock()
	t.resultIDs = append(t.resultIDs, resultID)
	t.mu.Unlock()
}

// ResultIDs 返回关联的结果 ID 列表副本
func (t *Task) ResultIDs() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, len(t.resultIDs))
	copy(out, t.resultIDs)
	return out
}

// Snapshot 返回任务的可序列化快照，用于前端展示
func (t *Task) Snapshot() TaskSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return TaskSnapshot{
		ID:          t.ID,
		Name:        t.Name,
		Type:        t.Options.Type,
		Mode:        t.Options.Mode,
		State:       t.GetState().String(),
		Priority:    int32(t.Priority),
		Targets:     t.Options.Targets,
		Progress:    t.Progress.Percent(),
		Done:        t.Progress.Done.Load(),
		Total:       t.Progress.Total.Load(),
		Success:     t.Progress.Success.Load(),
		Failed:      t.Progress.Failed.Load(),
		Elapsed:     t.Progress.Elapsed().String(),
		CreatedAt:   t.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   t.UpdatedAt.Format(time.RFC3339),
		Error:       t.Error,
		ResultCount: len(t.resultIDs),
		ParentID:    t.parentID,
	}
}

// TaskSnapshot 任务快照，用于序列化传输给前端
type TaskSnapshot struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        TaskType `json:"type"`
	Mode        ScanMode `json:"mode"`
	State       string   `json:"state"`
	Priority    int32    `json:"priority"`
	Targets     []string `json:"targets"`
	Progress    float64  `json:"progress"`
	Done        int64    `json:"done"`
	Total       int64    `json:"total"`
	Success     int64    `json:"success"`
	Failed      int64    `json:"failed"`
	Elapsed     string   `json:"elapsed"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
	Error       string   `json:"error,omitempty"`
	ResultCount int      `json:"result_count"`
	ParentID    string   `json:"parent_id,omitempty"`
}

// taskIDCounter 任务 ID 自增计数器
var taskIDCounter atomic.Uint64

// generateTaskID 生成全局唯一任务 ID
func generateTaskID() string {
	n := taskIDCounter.Add(1)
	return fmt.Sprintf("task-%d-%d", time.Now().Unix(), n)
}
