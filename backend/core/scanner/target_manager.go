// target_manager.go 提供目标管理器 TargetManager,负责扫描目标的解析、
// 去重与状态跟踪。支持单 URL、单 IP、IP 段(a.b.c.d-x 或 CIDR)与域名解析。
//
// 所有方法协程安全。解析阶段不发起任何网络请求,仅做字符串与地址展开。
package scanner

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"shadowless/backend/types"
)

// TargetStatus 描述目标在扫描过程中的状态。
type TargetStatus string

const (
	// TargetAlive 目标存活但尚未开始扫描。
	TargetAlive TargetStatus = "alive"
	// TargetDead 目标不可达。
	TargetDead TargetStatus = "dead"
	// TargetScanning 目标正在被扫描。
	TargetScanning TargetStatus = "scanning"
	// TargetDone 目标已完成扫描。
	TargetDone TargetStatus = "done"
)

// Target 描述单个扫描目标及其扫描状态。
type Target struct {
	// ID 目标唯一标识,由 TargetManager 在解析时分配(形如 "t-1")。
	ID string
	// Raw 原始目标字符串(用户提供)。
	Raw string
	// Host 主机名或 IP 地址。
	Host string
	// Port 端口,0 表示未指定(使用服务默认端口)。
	Port int
	// Service 服务名(http/https/ftp/...),由调用方识别后填充。
	Service string
	// URL 完整 URL,若可推断则非空。
	URL string
	// Status 当前扫描状态。
	Status TargetStatus
}

// TargetManager 维护一次扫描中的目标列表,负责目标解析、去重、
// 状态跟踪与漏洞关联。所有方法协程安全。
type TargetManager struct {
	mu      sync.RWMutex
	targets []*Target
	byID    map[string]*Target
	byKey   map[string]bool                  // 用于去重,key=host:port:service
	vulns   map[string][]types.Vulnerability // targetID -> vulns
	nextSeq int
}

// NewTargetManager 创建一个空的 TargetManager。
func NewTargetManager() *TargetManager {
	return &TargetManager{
		byID:  make(map[string]*Target),
		byKey: make(map[string]bool),
		vulns: make(map[string][]types.Vulnerability),
	}
}

// ParseTargets 解析原始目标字符串列表,返回本次新解析出的 Target 列表。
// 支持以下形式:
//   - 单 URL: http://example.com:8080/path 或 https://example.com
//   - 单 IP: 1.2.3.4
//   - IP 段(连字符): 1.2.3.4-1.2.3.10
//   - CIDR: 1.2.3.0/24(掩码长度需 >= 24,避免展开过大)
//   - 域名: example.com
//   - host:port: example.com:8080
//
// 已存在的重复目标会被自动去重(基于 host:port:service)。
// 返回的切片只包含本次新加入的目标,不包含先前已解析的重复项。
// 解析过程中遇到的第一个错误会通过 err 返回,但仍会尝试解析其他目标。
func (m *TargetManager) ParseTargets(rawTargets []string) ([]*Target, error) {
	if len(rawTargets) == 0 {
		return nil, nil
	}
	var out []*Target
	var firstErr error
	for _, raw := range rawTargets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parsed, err := parseOneTarget(raw)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		m.mu.Lock()
		for _, t := range parsed {
			key := targetDedupKey(t)
			if m.byKey[key] {
				continue
			}
			m.nextSeq++
			t.ID = fmt.Sprintf("t-%d", m.nextSeq)
			m.byKey[key] = true
			m.byID[t.ID] = t
			m.targets = append(m.targets, t)
			out = append(out, t)
		}
		m.mu.Unlock()
	}
	return out, firstErr
}

// MarkScanning 将指定目标标记为 scanning 状态。
// 不存在的 targetID 被忽略。
func (m *TargetManager) MarkScanning(targetID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.byID[targetID]; ok {
		t.Status = TargetScanning
	}
}

// MarkDone 将指定目标标记为 done 状态并关联发现的漏洞列表。
// 不存在的 targetID 被忽略。vulns 可为 nil。
func (m *TargetManager) MarkDone(targetID string, vulns []types.Vulnerability) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.byID[targetID]; ok {
		t.Status = TargetDone
		if vulns != nil {
			stored := make([]types.Vulnerability, len(vulns))
			copy(stored, vulns)
			m.vulns[targetID] = stored
		}
	}
}

// MarkDead 将指定目标标记为 dead(不可达)。
// 不存在的 targetID 被忽略。
func (m *TargetManager) MarkDead(targetID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.byID[targetID]; ok {
		t.Status = TargetDead
	}
}

// GetStatus 返回指定目标的当前状态。
// 不存在的 targetID 返回空字符串。
func (m *TargetManager) GetStatus(targetID string) TargetStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t, ok := m.byID[targetID]; ok {
		return t.Status
	}
	return ""
}

// Get 返回指定 ID 的 Target 副本指针。
// 不存在时返回 nil。返回的是内部指针,调用方不应修改其字段。
func (m *TargetManager) Get(targetID string) *Target {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.byID[targetID]
}

// ListAll 返回所有已解析目标,按加入顺序排列。
// 返回切片为副本,调用方可安全修改切片本身,但切片元素仍指向
// 内部 Target 实例,不应修改其字段。
func (m *TargetManager) ListAll() []*Target {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Target, len(m.targets))
	copy(out, m.targets)
	return out
}

// GetVulnerabilities 返回指定目标关联的漏洞列表。
// 不存在的 targetID 返回 nil。返回切片为副本。
func (m *TargetManager) GetVulnerabilities(targetID string) []types.Vulnerability {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.vulns[targetID]; ok {
		out := make([]types.Vulnerability, len(v))
		copy(out, v)
		return out
	}
	return nil
}

// Count 返回已解析目标数量。
func (m *TargetManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.targets)
}

// parseOneTarget 解析单个原始目标字符串为 Target 列表
// (一个 IP 段会展开为多个 Target)。
func parseOneTarget(raw string) ([]*Target, error) {
	// 形如 URL。
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return parseURLTarget(raw)
	}
	// CIDR / IP 段。
	if strings.Contains(raw, "/") {
		ips, err := expandCIDR(raw)
		if err != nil {
			return nil, err
		}
		return ipSliceToTargets(raw, ips), nil
	}
	if strings.Contains(raw, "-") && looksLikeIPRange(raw) {
		ips, err := expandIPRange(raw)
		if err != nil {
			return nil, err
		}
		return ipSliceToTargets(raw, ips), nil
	}
	// host:port 形式(注意 IPv6 不支持,简化处理)。
	if idx := strings.LastIndex(raw, ":"); idx > 0 && !strings.Contains(raw[idx+1:], ":") {
		host := raw[:idx]
		portStr := raw[idx+1:]
		// 排除 path 形式(由 URL 分支处理)。
		if !strings.ContainsAny(portStr, "/?#") {
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, fmt.Errorf("target_manager: invalid port in %q: %w", raw, err)
			}
			service := defaultServiceForPort(port)
			scheme := schemeForService(service)
			return []*Target{{
				Raw:     raw,
				Host:    host,
				Port:    port,
				Service: service,
				URL:     fmt.Sprintf("%s://%s:%d", scheme, host, port),
				Status:  TargetAlive,
			}}, nil
		}
	}
	// 单 IP 或域名。
	service := defaultServiceForHost(raw)
	port := defaultPortForService(service)
	scheme := schemeForService(service)
	return []*Target{{
		Raw:     raw,
		Host:    raw,
		Port:    port,
		Service: service,
		URL:     fmt.Sprintf("%s://%s:%d", scheme, raw, port),
		Status:  TargetAlive,
	}}, nil
}

// parseURLTarget 解析 http(s)://... 形式的目标。
func parseURLTarget(raw string) ([]*Target, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("target_manager: parse url %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("target_manager: url %q missing host", raw)
	}
	portStr := u.Port()
	port := 0
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("target_manager: invalid port in %q: %w", raw, err)
		}
	} else {
		if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 80
		}
	}
	service := u.Scheme
	if service == "" {
		service = "http"
	}
	return []*Target{{
		Raw:     raw,
		Host:    host,
		Port:    port,
		Service: service,
		URL:     u.String(),
		Status:  TargetAlive,
	}}, nil
}

// ipSliceToTargets 将 IP 字符串切片转换为 Target 列表,默认服务为 http。
func ipSliceToTargets(raw string, ips []string) []*Target {
	out := make([]*Target, 0, len(ips))
	for _, ip := range ips {
		out = append(out, &Target{
			Raw:     raw,
			Host:    ip,
			Port:    80,
			Service: "http",
			URL:     "http://" + ip,
			Status:  TargetAlive,
		})
	}
	return out
}

// targetDedupKey 构造目标去重 key: host:port:service。
func targetDedupKey(t *Target) string {
	svc := t.Service
	if svc == "" {
		svc = "_"
	}
	return t.Host + ":" + strconv.Itoa(t.Port) + ":" + svc
}

// schemeForService 按服务名返回 URL scheme,默认 http。
func schemeForService(service string) string {
	if strings.EqualFold(service, "https") {
		return "https"
	}
	return "http"
}

// defaultServiceForPort 按常见端口推断服务名。
func defaultServiceForPort(port int) string {
	switch port {
	case 80, 8080, 8000, 8888:
		return "http"
	case 443, 8443:
		return "https"
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25, 465, 587:
		return "smtp"
	case 3306:
		return "mysql"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	case 3389:
		return "rdp"
	case 5985, 5986:
		return "winrm"
	default:
		return "unknown"
	}
}

// defaultServiceForHost 按主机名推断服务,默认 http。
// 当前实现不区分主机名形式,统一返回 http;后续可扩展为根据
// 子域名(如 ftp.*)等启发式规则推断。
func defaultServiceForHost(host string) string {
	_ = host
	return "http"
}

// defaultPortForService 按服务名返回默认端口。
func defaultPortForService(service string) int {
	switch service {
	case "http":
		return 80
	case "https":
		return 443
	case "ftp":
		return 21
	case "ssh":
		return 22
	case "telnet":
		return 23
	case "smtp":
		return 25
	case "mysql":
		return 3306
	case "postgresql":
		return 5432
	case "redis":
		return 6379
	case "mongodb":
		return 27017
	case "rdp":
		return 3389
	default:
		return 80
	}
}

// looksLikeIPRange 判断 raw 是否形如 a.b.c.d-a.b.c.d 或 a.b.c.d-e 的 IP 段。
// 简化判断:仅检查连字符两侧是否包含至少一个点。
func looksLikeIPRange(raw string) bool {
	idx := strings.Index(raw, "-")
	if idx <= 0 || idx >= len(raw)-1 {
		return false
	}
	left := raw[:idx]
	right := raw[idx+1:]
	return strings.Contains(left, ".") || strings.Contains(right, ".")
}

// expandIPRange 展开 a.b.c.d-a.b.c.d 或 a.b.c.d-e 形式的 IP 段为 IP 列表。
// 仅支持 IPv4。展开超过 65536 个地址时返回错误以防内存爆炸。
func expandIPRange(raw string) ([]string, error) {
	parts := strings.SplitN(raw, "-", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("target_manager: invalid ip range %q", raw)
	}
	startIP := net.ParseIP(strings.TrimSpace(parts[0]))
	if startIP == nil || startIP.To4() == nil {
		return nil, fmt.Errorf("target_manager: invalid start ip in range %q", raw)
	}
	rightStr := strings.TrimSpace(parts[1])
	endIP := net.ParseIP(rightStr)
	if endIP == nil || endIP.To4() == nil {
		// 可能是最后一段数字,如 1.2.3.4-10。
		lastDot := strings.LastIndex(parts[0], ".")
		if lastDot < 0 {
			return nil, fmt.Errorf("target_manager: invalid end ip in range %q", raw)
		}
		base := parts[0][:lastDot+1]
		fullEnd := base + rightStr
		endIP = net.ParseIP(fullEnd)
		if endIP == nil || endIP.To4() == nil {
			return nil, fmt.Errorf("target_manager: invalid end ip in range %q", raw)
		}
	}
	start := ipToUint32(startIP.To4())
	end := ipToUint32(endIP.To4())
	if end < start {
		return nil, fmt.Errorf("target_manager: end ip less than start ip in %q", raw)
	}
	if end-start > 65536 {
		return nil, fmt.Errorf("target_manager: ip range %q too broad, max 65536 addresses", raw)
	}
	out := make([]string, 0, int(end-start)+1)
	for addr := start; addr <= end; addr++ {
		out = append(out, uint32ToIP(addr))
	}
	return out, nil
}

// expandCIDR 展开 a.b.c.d/len 形式的 CIDR 为 IP 列表。
// 仅支持 IPv4。掩码长度 < 24 时返回错误以防内存爆炸。
func expandCIDR(cidr string) ([]string, error) {
	parts := strings.SplitN(cidr, "/", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("target_manager: invalid cidr %q", cidr)
	}
	ipStr := parts[0]
	maskStr := parts[1]
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("target_manager: invalid ip in cidr %q", cidr)
	}
	mask, err := strconv.Atoi(maskStr)
	if err != nil || mask < 0 || mask > 32 {
		return nil, fmt.Errorf("target_manager: invalid mask in cidr %q: %w", cidr, err)
	}
	if mask < 24 {
		return nil, fmt.Errorf("target_manager: cidr mask %d too broad, minimum 24", mask)
	}
	ipUint := ipToUint32(ip.To4())
	var networkMask uint32
	if mask == 0 {
		networkMask = 0
	} else {
		networkMask = ^uint32(0) << (32 - mask)
	}
	network := ipUint & networkMask
	broadcast := network | ^networkMask
	var out []string
	// 跳过网络地址与广播地址(掩码长度 < 31 时)。
	if mask >= 31 {
		for addr := network; addr <= broadcast; addr++ {
			out = append(out, uint32ToIP(addr))
		}
	} else {
		for addr := network + 1; addr < broadcast; addr++ {
			out = append(out, uint32ToIP(addr))
		}
	}
	return out, nil
}

// ipToUint32 将 4 字节 IPv4 转为 uint32。
func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// uint32ToIP 将 uint32 转为点分十进制 IPv4 字符串。
func uint32ToIP(addr uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		(addr>>24)&0xff, (addr>>16)&0xff, (addr>>8)&0xff, addr&0xff)
}

// ErrEmptyTargetList 在调用方传入空目标列表时由 ParseTargets 间接表达。
// 当前 ParseTargets 直接返回 nil, nil,本错误保留供未来扩展使用。
var ErrEmptyTargetList = errors.New("target_manager: empty target list")
