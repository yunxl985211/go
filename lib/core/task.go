package core

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// TaskState 任务全状态流转：待执行 → 运行中 → (暂停) → 已完成 / 已终止。
type TaskState string

const (
	StatePending   TaskState = "pending"
	StateRunning   TaskState = "running"
	StatePaused    TaskState = "paused"
	StateCompleted TaskState = "completed"
	StateTerminated TaskState = "terminated"
	StateFailed    TaskState = "failed"
)

// TaskKind 任务种类，对应不同业务模块。
type TaskKind string

const (
	KindDiscovery  TaskKind = "discovery"  // 资产发现
	KindVulnSys    TaskKind = "vuln_sys"   // 系统漏洞扫描
	KindVulnWeb    TaskKind = "vuln_web"   // Web 漏洞扫描
	KindBrute      TaskKind = "brute"      // 暴力破解
	KindDatabase   TaskKind = "database"   // 数据库检测
	KindContainer  TaskKind = "container"  // 容器安全
	KindCompliance TaskKind = "compliance" // 合规审计
)

// TaskOptions 扫描任务的可配置参数。模块按需读取。
type TaskOptions struct {
	Ports              []int   `json:"ports,omitempty"`              // 指定端口；空则用 Top-N
	TopPorts           int     `json:"top_ports,omitempty"`          // Top-N 端口
	Concurrency        int     `json:"concurrency,omitempty"`        // 单任务并发数
	TimeoutSec         int     `json:"timeout_sec,omitempty"`        // 单目标超时
	ServiceFingerprint bool    `json:"service_fingerprint"`         // 是否做服务指纹识别
	OSFingerprint      bool    `json:"os_fingerprint"`               // 是否做 OS 指纹识别
	WAFBypass          bool    `json:"waf_bypass"`                   // 是否启用 WAF 绕过
	Proxy              string  `json:"proxy,omitempty"`              // 单任务代理覆盖
	Modules            []string `json:"modules,omitempty"`           // 启用的子模块
	Extra              map[string]any `json:"extra,omitempty"`       // 模块扩展参数
}

// Task 封装扫描任务的参数、状态、生命周期、进度管理逻辑。
type Task struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      TaskKind   `json:"kind"`
	Targets   []string   `json:"targets"` // 主机/IP/URL/网段
	Options   TaskOptions `json:"options"`
	State     TaskState  `json:"state"`
	Priority  int        `json:"priority"` // 0=普通, 1=高, 2=紧急
	CreatedAt time.Time  `json:"created_at"`
	StartedAt time.Time  `json:"started_at,omitempty"`
	EndedAt   time.Time  `json:"ended_at,omitempty"`
	Error     string     `json:"error,omitempty"`

	// 进度统计（原子操作，避免锁竞争）
	done    atomic.Int64
	total   atomic.Int64

	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	pauseCh  chan struct{}
}

// NewTask 构造一个待执行的任务。
func NewTask(kind TaskKind, name string, targets []string, opts TaskOptions) *Task {
	return &Task{
		ID:        uuid.NewString(),
		Name:      name,
		Kind:      kind,
		Targets:   targets,
		Options:   opts,
		State:     StatePending,
		Priority:  0,
		CreatedAt: time.Now(),
	}
}

// SetTotal 设置总量，用于进度计算。
func (t *Task) SetTotal(n int) { t.total.Store(int64(n)) }

// IncDone 让完成量+1。
func (t *Task) IncDone() { t.done.Add(1) }

// setDone 直接设置已完成量（worker 上下文使用）。
func (t *Task) setDone(n int64) { t.done.Store(n) }

// Progress 返回 (done, total, percent)。
func (t *Task) Progress() (int64, int64, float64) {
	d := t.done.Load()
	tot := t.total.Load()
	if tot == 0 {
		return d, tot, 0
	}
	return d, tot, float64(d) / float64(tot) * 100
}

// SetState 状态流转。
func (t *Task) SetState(s TaskState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.State = s
	if s == StateRunning && t.StartedAt.IsZero() {
		t.StartedAt = time.Now()
	}
	if s == StateCompleted || s == StateTerminated || s == StateFailed {
		t.EndedAt = time.Now()
	}
}

// bindContext 绑定可取消上下文（由 scheduler 调用）。
func (t *Task) bindContext(parent context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ctx, t.cancel = context.WithCancel(parent)
}

// Context 返回任务上下文，模块应监听 ctx.Done() 以响应暂停/终止。
func (t *Task) Context() context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx == nil {
		return context.Background()
	}
	return t.ctx
}

// Pause 暂停任务（通过取消 ctx + 设置 paused 状态实现，恢复由 scheduler 重新入队）。
func (t *Task) Pause() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
	t.State = StatePaused
}

// Terminate 终止任务。
func (t *Task) Terminate() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
	t.State = StateTerminated
}

// IsFinished 任务是否处于终态。
func (t *Task) IsFinished() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.State == StateCompleted || t.State == StateTerminated || t.State == StateFailed
}

// Snapshot 返回可安全序列化的快照。
func (t *Task) Snapshot() *Task {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := *t
	done, total, pct := t.Progress()
	_ = done
	_ = total
	_ = pct
	return &cp
}

// Duration 任务运行时长。
func (t *Task) Duration() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	end := t.EndedAt
	if end.IsZero() {
		end = time.Now()
	}
	start := t.StartedAt
	if start.IsZero() {
		return 0
	}
	return end.Sub(start)
}
