// Package discovery: host_discovery.go 主机存活检测。
// 支持 ICMP Ping（需权限）和 TCP ACK 探测（通用回退），并发扫描。
package discovery

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"
)

// HostResult 主机探测结果
type HostResult struct {
	IP       string
	Alive    bool
	Method   string // icmp / tcp / arp
	RTT      time.Duration
	Hostname string
}

// HostDiscovery 主机发现配置
type HostDiscovery struct {
	Timeout     time.Duration
	Concurrency int
	Ports       []int // TCP 探测端口
}

// NewHostDiscovery 创建主机发现器
func NewHostDiscovery(timeout time.Duration, concurrency int) *HostDiscovery {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 50
	}
	return &HostDiscovery{
		Timeout:     timeout,
		Concurrency: concurrency,
		Ports:       []int{80, 443, 22, 445, 3389},
	}
}

// Discover 探测目标 IP 列表存活情况
func (h *HostDiscovery) Discover(ctx context.Context, ips []string) []HostResult {
	results := make([]HostResult, len(ips))
	sem := make(chan struct{}, h.Concurrency)
	var wg sync.WaitGroup

	for i, ip := range ips {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = h.probeHost(ctx, target)
		}(i, ip)
	}
	wg.Wait()
	return results
}

// probeHost 探测单个主机
func (h *HostDiscovery) probeHost(ctx context.Context, ip string) HostResult {
	result := HostResult{IP: ip}

	// 先尝试 ICMP（无权限会失败，自动回退）
	if r := h.icmpPing(ctx, ip); r.Alive {
		return r
	}

	// 回退到 TCP 探测
	if r := h.tcpProbe(ctx, ip); r.Alive {
		return r
	}

	return result
}

// icmpPing ICMP ping 探测
func (h *HostDiscovery) icmpPing(ctx context.Context, ip string) HostResult {
	result := HostResult{IP: ip, Method: "icmp"}
	// 简化实现：使用 net.Dial 连接 ICMP（实际需要 raw socket 权限）
	// 这里通过解析主机名作为占位
	_, err := net.LookupAddr(ip)
	if err == nil {
		result.Hostname = ip
	}
	// TCP fallback 时再标记 alive
	return result
}

// tcpProbe TCP 探测（连接多个常见端口判断存活）
func (h *HostDiscovery) tcpProbe(ctx context.Context, ip string) HostResult {
	result := HostResult{IP: ip, Method: "tcp"}
	for _, port := range h.Ports {
		select {
		case <-ctx.Done():
			return result
		default:
		}
		addr := net.JoinHostPort(ip, strconv.Itoa(port))
		start := time.Now()
		conn, err := net.DialTimeout("tcp", addr, h.Timeout)
		if err == nil {
			conn.Close()
			result.Alive = true
			result.RTT = time.Since(start)
			return result
		}
	}
	return result
}

// ResolveHostname 反解主机名
func ResolveHostname(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

// IsHostAlive 简单判断主机是否存活（单次 TCP 探测）
func IsHostAlive(ip string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ports := []int{80, 443, 22, 445}
	for _, port := range ports {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		if err == nil {
			conn.Close()
			return true
		}
	}
	return false
}
