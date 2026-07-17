package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RiskLevel 风险等级
type RiskLevel string

const (
	RiskInfo     RiskLevel = "info"     // 信息：低风险信息泄露
	RiskLow      RiskLevel = "low"      // 低危
	RiskMedium   RiskLevel = "medium"   // 中危
	RiskHigh     RiskLevel = "high"     // 高危
	RiskCritical RiskLevel = "critical" // 严重
)

// SeverityWeight 风险等级权重，用于排序与统计
var SeverityWeight = map[RiskLevel]int{
	RiskInfo:     1,
	RiskLow:      2,
	RiskMedium:   3,
	RiskHigh:     4,
	RiskCritical: 5,
}

// ResultStatus 结果状态
type ResultStatus string

const (
	ResultStatusConfirmed ResultStatus = "confirmed" // 已确认漏洞
	ResultStatusSuspected ResultStatus = "suspected" // 疑似漏洞，需人工复核
	ResultStatusFalse     ResultStatus = "false_pos" // 误报
)

// Evidence 漏洞验证证据
type Evidence struct {
	// Type 证据类型：request/response/payload/output
	Type string `json:"type"`
	// Title 证据标题
	Title string `json:"title"`
	// Detail 证据详情（请求包、响应片段、Payload 等）
	Detail string `json:"detail"`
	// Highlight 需要高亮的关键字
	Highlight []string `json:"highlight,omitempty"`
}

// Remediation 修复建议
type Remediation struct {
	Summary string `json:"summary"`           // 修复概述
	Steps   []string `json:"steps,omitempty"` // 详细步骤
	Refs    []string `json:"refs,omitempty"`  // 参考链接
}

// Result 扫描结果统一模型
type Result struct {
	ID         string       `json:"id"`
	TaskID     string       `json:"task_id"`
	Name       string       `json:"name"`        // 漏洞名称
	Category   string       `json:"category"`    // 漏洞类别，如 sql_injection / xss / rce
	CVE        string       `json:"cve,omitempty"`
	CWE        string       `json:"cwe,omitempty"`
	Risk       RiskLevel    `json:"risk"`
	Status     ResultStatus `json:"status"`
	Target     string       `json:"target"` // 受影响目标
	URL        string       `json:"url,omitempty"`
	Method     string       `json:"method,omitempty"`
	Param      string       `json:"param,omitempty"`
	Port       int          `json:"port,omitempty"`
	Service    string       `json:"service,omitempty"`  // 服务指纹
	Product    string       `json:"product,omitempty"`  // 产品/组件
	Version    string       `json:"version,omitempty"` // 版本号
	Evidence   []Evidence   `json:"evidence"`
	Remediation Remediation `json:"remediation"`
	CreatedAt  time.Time    `json:"created_at"`

	// dedupKey 用于去重的指纹，由 computeDedupKey 计算
	dedupKey string `json:"-"`
}

// ComputeDedupKey 计算去重键
// 同一目标 + 同一漏洞类别 + 同一参数 视为同一漏洞
func (r *Result) ComputeDedupKey() string {
	if r.dedupKey != "" {
		return r.dedupKey
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s", normalize(r.Target), normalize(r.Category), normalize(r.URL), normalize(r.Param), normalize(r.CVE))
	r.dedupKey = hex.EncodeToString(h.Sum(nil))[:16]
	return r.dedupKey
}

// DedupKey 返回已计算的去重键
func (r *Result) DedupKey() string {
	if r.dedupKey == "" {
		return r.ComputeDedupKey()
	}
	return r.dedupKey
}

// normalize 字符串规范化，用于去重比较
func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// ResultStore 扫描结果统一存储模型，实现结果聚合、去重、风险分级、内存存储逻辑
type ResultStore struct {
	mu        sync.RWMutex
	byID      map[string]*Result       // 按 ID 索引
	byDedup   map[string]*Result       // 按去重键索引（保留首次记录）
	byTask    map[string][]string      // 按任务 ID 索引
	byTarget  map[string][]string      // 按目标索引
	total     atomic.Int64             // 总结果数
	byRisk    map[RiskLevel]int        // 按风险等级统计
	byCategory map[string]int          // 按类别统计
	listener  []func(*Result)          // 结果到达监听器（用于实时推送前端）
	listMu    sync.RWMutex
}

// NewResultStore 创建结果存储
func NewResultStore() *ResultStore {
	return &ResultStore{
		byID:       make(map[string]*Result),
		byDedup:    make(map[string]*Result),
		byTask:     make(map[string][]string),
		byTarget:   make(map[string][]string),
		byRisk:     make(map[RiskLevel]int),
		byCategory: make(map[string]int),
	}
}

// Add 添加一条扫描结果，自动去重与聚合
// 返回 (最终结果, 是否为新增)
func (s *ResultStore) Add(r *Result) (*Result, bool) {
	if r.ID == "" {
		r.ID = generateResultID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	key := r.DedupKey()

	s.mu.Lock()
	defer s.mu.Unlock()

	// 去重：已存在同 dedupKey 的记录则升级风险等级与证据
	if exist, ok := s.byDedup[key]; ok {
		// 合并证据，避免重复条目
		exist.Evidence = mergeEvidence(exist.Evidence, r.Evidence)
		// 风险等级取较高者
		if SeverityWeight[r.Risk] > SeverityWeight[exist.Risk] {
			exist.Risk = r.Risk
		}
		// 状态升级：suspected -> confirmed
		if r.Status == ResultStatusConfirmed && exist.Status != ResultStatusConfirmed {
			exist.Status = ResultStatusConfirmed
		}
		s.notify(exist)
		return exist, false
	}

	// 新增
	cp := *r
	s.byID[r.ID] = &cp
	s.byDedup[key] = &cp
	s.byTask[r.TaskID] = append(s.byTask[r.TaskID], r.ID)
	s.byTarget[r.Target] = append(s.byTarget[r.Target], r.ID)
	s.total.Add(1)
	s.byRisk[r.Risk]++
	s.byCategory[r.Category]++
	s.notify(&cp)
	return &cp, true
}

// Get 按 ID 获取结果
func (s *ResultStore) Get(id string) (*Result, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	cp := *r
	return &cp, true
}

// ListByTask 列出某任务的所有结果
func (s *ResultStore) ListByTask(taskID string) []*Result {
	s.mu.RLock()
	ids := s.byTask[taskID]
	s.mu.RUnlock()
	return s.batchGet(ids)
}

// ListByTarget 列出某目标的所有结果
func (s *ResultStore) ListByTarget(target string) []*Result {
	s.mu.RLock()
	ids := s.byTarget[target]
	s.mu.RUnlock()
	return s.batchGet(ids)
}

// List 列出所有结果，按风险等级降序、时间升序
func (s *ResultStore) List(filter ResultFilter) []*Result {
	s.mu.RLock()
	ids := make([]string, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	s.mu.RUnlock()

	out := s.batchGet(ids)
	// 应用过滤
	out = filter.Apply(out)
	// 排序：风险等级降序，同等级按时间升序
	sort.Slice(out, func(i, j int) bool {
		wi, wj := SeverityWeight[out[i].Risk], SeverityWeight[out[j].Risk]
		if wi != wj {
			return wi > wj
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Stats 返回统计信息
func (s *ResultStore) Stats() ResultStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ResultStats{
		Total:    s.total.Load(),
		ByRisk:   copyMap(s.byRisk),
		ByCategory: copyMap(s.byCategory),
		ByTarget: len(s.byTarget),
	}
}

// OnResult 注册结果到达监听器，返回取消注册函数
func (s *ResultStore) OnResult(fn func(*Result)) func() {
	s.listMu.Lock()
	defer s.listMu.Unlock()
	s.listener = append(s.listener, fn)
	idx := len(s.listener) - 1
	return func() {
		s.listMu.Lock()
		defer s.listMu.Unlock()
		s.listener[idx] = nil
	}
}

// notify 触发监听器（在 s.mu 持锁状态下调用，监听器需要快速返回）
func (s *ResultStore) notify(r *Result) {
	s.listMu.RLock()
	listeners := s.listener
	s.listMu.RUnlock()
	for _, fn := range listeners {
		if fn != nil {
			fn(r)
		}
	}
}

// batchGet 批量按 ID 获取结果
func (s *ResultStore) batchGet(ids []string) []*Result {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Result, 0, len(ids))
	for _, id := range ids {
		if r, ok := s.byID[id]; ok {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out
}

// Clear 清空所有结果
func (s *ResultStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = make(map[string]*Result)
	s.byDedup = make(map[string]*Result)
	s.byTask = make(map[string][]string)
	s.byTarget = make(map[string][]string)
	s.byRisk = make(map[RiskLevel]int)
	s.byCategory = make(map[string]int)
	s.total.Store(0)
}

// ResultStats 结果统计
type ResultStats struct {
	Total      int64             `json:"total"`
	ByRisk     map[RiskLevel]int `json:"by_risk"`
	ByCategory map[string]int    `json:"by_category"`
	ByTarget   int               `json:"by_target"`
}

// ResultFilter 结果过滤器
type ResultFilter struct {
	TaskID   string
	Target   string
	Risk     RiskLevel
	Category string
	Status   ResultStatus
	Keyword  string
	Limit    int
	Offset   int
}

// Apply 应用过滤条件
func (f ResultFilter) Apply(in []*Result) []*Result {
	out := in[:0:0]
	for _, r := range in {
		if f.TaskID != "" && r.TaskID != f.TaskID {
			continue
		}
		if f.Target != "" && r.Target != f.Target {
			continue
		}
		if f.Risk != "" && r.Risk != f.Risk {
			continue
		}
		if f.Category != "" && r.Category != f.Category {
			continue
		}
		if f.Status != "" && r.Status != f.Status {
			continue
		}
		if f.Keyword != "" {
			kw := strings.ToLower(f.Keyword)
			if !strings.Contains(strings.ToLower(r.Name), kw) &&
				!strings.Contains(strings.ToLower(r.URL), kw) &&
				!strings.Contains(strings.ToLower(r.Target), kw) {
				continue
			}
		}
		out = append(out, r)
	}
	if f.Offset > 0 && f.Offset < len(out) {
		out = out[f.Offset:]
	}
	if f.Limit > 0 && f.Limit < len(out) {
		out = out[:f.Limit]
	}
	return out
}

// mergeEvidence 合并证据，去重相同 Title
func mergeEvidence(a, b []Evidence) []Evidence {
	seen := make(map[string]bool, len(a))
	for _, e := range a {
		seen[e.Title] = true
	}
	for _, e := range b {
		if !seen[e.Title] {
			a = append(a, e)
			seen[e.Title] = true
		}
	}
	return a
}

// copyMap 复制 map
func copyMap[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// resultIDCounter 结果 ID 计数器
var resultIDCounter atomic.Uint64

// generateResultID 生成结果 ID
func generateResultID() string {
	n := resultIDCounter.Add(1)
	return fmt.Sprintf("res-%d-%d", time.Now().Unix(), n)
}

// GradeRisk 根据漏洞类别与命中证据自动判定风险等级
// 业务模块可调用此函数快速给出默认分级
func GradeRisk(category string, evidenceCount int, confirmed bool) RiskLevel {
	base, ok := defaultRiskByCategory[category]
	if !ok {
		base = RiskMedium
	}
	// 命中证据不足则降级为疑似
	if evidenceCount == 0 {
		return RiskInfo
	}
	if !confirmed && base == RiskCritical {
		return RiskHigh
	}
	return base
}

// defaultRiskByCategory 各类别默认风险等级
var defaultRiskByCategory = map[string]RiskLevel{
	"sql_injection":   RiskHigh,
	"rce":             RiskCritical,
	"ssrf":            RiskHigh,
	"file_upload":     RiskCritical,
	"xss":             RiskMedium,
	"csrf":            RiskMedium,
	"xxe":             RiskHigh,
	"unauth":          RiskMedium,
	"weak_password":   RiskHigh,
	"info_leak":       RiskInfo,
	"privilege_escal": RiskCritical,
	"deserialization": RiskCritical,
}
