package core

import (
	"sync"
	"time"

	"github.com/google/uuid"
)

// RiskLevel 漏洞风险等级。
type RiskLevel string

const (
	RiskInfo     RiskLevel = "info"
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// ResultType 结果类型：漏洞、资产、敏感信息、合规项等。
type ResultType string

const (
	ResultVuln       ResultType = "vuln"
	ResultAsset      ResultType = "asset"
	ResultPort       ResultType = "port"
	ResultService    ResultType = "service"
	ResultSensitive  ResultType = "sensitive"
	ResultCompliance ResultType = "compliance"
)

// Result 是扫描结果的统一模型。
// 包含漏洞名称、风险等级、影响资产、验证证据、修复建议等字段。
// 结果统一汇总到 ResultStore 进行去重、风险分级、内存存储。
type Result struct {
	ID           string     `json:"id"`
	TaskID       string     `json:"task_id"`
	Type         ResultType `json:"type"`
	Name         string     `json:"name"`           // 漏洞名称 / 资产标识
	Risk         RiskLevel  `json:"risk"`           // 风险等级
	Target       string     `json:"target"`         // 影响资产 (host:port / URL)
	Service      string     `json:"service"`        // 服务类型
	Port         int        `json:"port,omitempty"` // 端口号
	Protocol     string     `json:"protocol"`       // tcp / udp / http
	Evidence     string     `json:"evidence"`       // 验证证据（响应片段/Banner）
	Payload      string     `json:"payload,omitempty"`
	Solution     string     `json:"solution"`       // 修复建议
	CVE          string     `json:"cve,omitempty"`
	Tags         []string   `json:"tags,omitempty"`
	Module       string     `json:"module"`         // 产出该结果的模块名
	FoundAt      time.Time  `json:"found_at"`
}

// NewResult 构造一个带唯一 ID 与时间戳的结果。
func NewResult(taskID string) *Result {
	return &Result{
		ID:      uuid.NewString(),
		TaskID:  taskID,
		FoundAt: time.Now(),
	}
}

// ResultEmitter 由 worker 上下文实现，模块通过它实时推送结果。
// 结果会同时进入内存存储与 WebSocket 推送通道。
type ResultEmitter interface {
	Emit(r *Result)
	Log(level LogLevel, msg string)
	Progress(done, total int)
}

// ResultStore 是扫描结果统一模型存储：聚合、去重、风险分级、内存存储。
// 零本地日志设计：所有结果仅存内存，进程退出即销毁。
type ResultStore struct {
	mu      sync.RWMutex
	results map[string][]*Result // taskID -> results
	dedup   map[string]struct{}  // 去重键
}

// NewResultStore 构造内存结果存储。
func NewResultStore() *ResultStore {
	return &ResultStore{
		results: make(map[string][]*Result),
		dedup:   make(map[string]struct{}),
	}
}

// Add 写入一条结果。基于 type+target+name+cve 生成去重键，重复结果会被忽略。
// 返回 true 表示这是一条新结果。
func (s *ResultStore) Add(r *Result) bool {
	if r == nil {
		return false
	}
	key := dedupKey(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.dedup[key]; exists {
		return false
	}
	s.dedup[key] = struct{}{}
	s.results[r.TaskID] = append(s.results[r.TaskID], r)
	return true
}

// Get 返回指定任务的所有结果。
func (s *ResultStore) Get(taskID string) []*Result {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Result, len(s.results[taskID]))
	copy(out, s.results[taskID])
	return out
}

// Count 返回指定任务的结果数。
func (s *ResultStore) Count(taskID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.results[taskID])
}

// Stats 返回任务的风险等级分布统计。
func (s *ResultStore) Stats(taskID string) map[RiskLevel]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stats := map[RiskLevel]int{
		RiskCritical: 0, RiskHigh: 0, RiskMedium: 0, RiskLow: 0, RiskInfo: 0,
	}
	for _, r := range s.results[taskID] {
		stats[r.Risk]++
	}
	return stats
}

// Clear 清空指定任务的结果（任务删除时调用）。
func (s *ResultStore) Clear(taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.results[taskID] {
		delete(s.dedup, dedupKey(r))
	}
	delete(s.results, taskID)
}

// dedupKey 生成去重键：类型 + 目标 + 名称 + CVE。
func dedupKey(r *Result) string {
	return string(r.Type) + "|" + r.Target + "|" + r.Name + "|" + r.CVE
}
