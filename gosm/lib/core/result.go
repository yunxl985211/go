// Package core: result.go 内存结果存储。
// 通过切片 + sync.RWMutex 实现线程安全的资产/漏洞存储，
// 超过容量上限自动 LRU 淘汰，零文件操作。
package core

import "sync"

// Asset 资产信息
type Asset struct {
	ID         string   `json:"id"`
	IP         string   `json:"ip"`
	Hostname   string   `json:"hostname"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"`
	Service    string   `json:"service"`
	Version    string   `json:"version"`
	OS         string   `json:"os"`
	WebApp     string   `json:"webApp"`
	Tags       []string `json:"tags"`
	Discovered int64    `json:"discovered"` // unix timestamp
}

// Vulnerability 漏洞信息
type Vulnerability struct {
	ID          string `json:"id"`
	TaskID      string `json:"taskId"`
	Name        string `json:"name"`
	Severity    string `json:"severity"` // info/low/medium/high/critical
	Category    string `json:"category"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Target      string `json:"target"`
	CVE         string `json:"cve"`
	References  []string `json:"references"`
	Discovered  int64  `json:"discovered"`
}

// ResultStats 结果统计
type ResultStats struct {
	TotalAssets   int            `json:"totalAssets"`
	TotalVulns    int            `json:"totalVulns"`
	Severity      map[string]int `json:"severity"`
}

// ResultStore 内存结果存储
type ResultStore struct {
	mu       sync.RWMutex
	capacity int
	assets   []Asset
	vulns    []Vulnerability
	assetMap map[string]*Asset
	vulnMap  map[string]*Vulnerability
}

// NewResultStore 创建结果存储
func NewResultStore(capacity int) *ResultStore {
	if capacity <= 0 {
		capacity = 1000
	}
	return &ResultStore{
		capacity: capacity,
		assets:   make([]Asset, 0, capacity),
		vulns:    make([]Vulnerability, 0, capacity),
		assetMap: make(map[string]*Asset),
		vulnMap:  make(map[string]*Vulnerability),
	}
}

// AddAsset 添加资产，超过容量则 LRU 淘汰
func (s *ResultStore) AddAsset(a Asset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == "" {
		a.ID = "A-" + a.IP + "-" + intToStr(a.Port)
	}
	if existing, ok := s.assetMap[a.ID]; ok {
		// 更新已有
		*existing = a
		return
	}
	s.assets = append(s.assets, a)
	s.assetMap[a.ID] = &s.assets[len(s.assets)-1]
	// LRU 淘汰
	if len(s.assets) > s.capacity {
		removed := s.assets[0]
		delete(s.assetMap, removed.ID)
		s.assets = s.assets[1:]
	}
}

// AddVuln 添加漏洞，超过容量则 LRU 淘汰
func (s *ResultStore) AddVuln(v Vulnerability) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.ID == "" {
		v.ID = "V-" + v.Name + "-" + v.Target
	}
	if existing, ok := s.vulnMap[v.ID]; ok {
		*existing = v
		return
	}
	s.vulns = append(s.vulns, v)
	s.vulnMap[v.ID] = &s.vulns[len(s.vulns)-1]
	// LRU 淘汰
	if len(s.vulns) > s.capacity {
		removed := s.vulns[0]
		delete(s.vulnMap, removed.ID)
		s.vulns = s.vulns[1:]
	}
}

// GetAsset 根据 ID 获取资产
func (s *ResultStore) GetAsset(id string) *Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if a, ok := s.assetMap[id]; ok {
		// 返回拷贝
		copy := *a
		return &copy
	}
	return nil
}

// GetVuln 根据 ID 获取漏洞
func (s *ResultStore) GetVuln(id string) *Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.vulnMap[id]; ok {
		c := *v
		return &c
	}
	return nil
}

// ListAssets 返回所有资产（拷贝）
func (s *ResultStore) ListAssets() []Asset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Asset, len(s.assets))
	copy(out, s.assets)
	return out
}

// ListVulns 返回所有漏洞（拷贝）
func (s *ResultStore) ListVulns() []Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Vulnerability, len(s.vulns))
	copy(out, s.vulns)
	return out
}

// ListVulnsBySeverity 按严重等级过滤漏洞
func (s *ResultStore) ListVulnsBySeverity(severity string) []Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Vulnerability
	for _, v := range s.vulns {
		if v.Severity == severity {
			out = append(out, v)
		}
	}
	return out
}

// ListVulnsByTask 按任务 ID 过滤漏洞
func (s *ResultStore) ListVulnsByTask(taskID string) []Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Vulnerability
	for _, v := range s.vulns {
		if v.TaskID == taskID {
			out = append(out, v)
		}
	}
	return out
}

// ListVulnsPaged 分页查询漏洞
func (s *ResultStore) ListVulnsPaged(page, size int) ([]Vulnerability, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := len(s.vulns)
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	start := (page - 1) * size
	if start >= total {
		return nil, total
	}
	end := start + size
	if end > total {
		end = total
	}
	out := make([]Vulnerability, end-start)
	copy(out, s.vulns[start:end])
	return out, total
}

// Clear 清空所有结果
func (s *ResultStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assets = make([]Asset, 0, s.capacity)
	s.vulns = make([]Vulnerability, 0, s.capacity)
	s.assetMap = make(map[string]*Asset)
	s.vulnMap = make(map[string]*Vulnerability)
}

// Stats 返回统计信息
func (s *ResultStore) Stats() ResultStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stats := ResultStats{
		TotalAssets: len(s.assets),
		TotalVulns:  len(s.vulns),
		Severity:    make(map[string]int),
	}
	for _, v := range s.vulns {
		stats.Severity[v.Severity]++
	}
	return stats
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
