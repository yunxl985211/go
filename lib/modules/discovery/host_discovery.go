// Package discovery 中的 host_discovery.go 实现主机存活探测功能。
//
// 主要职责：
//   - 支持 ICMP Ping、TCP SYN、ARP、UDP 四种存活探测模式
//   - 统一对外暴露 Discover 接口，按目标主机批量探测
//   - 返回存活主机信息列表，包含地址、延迟、识别到的 MAC 等
package discovery

import "time"

// DiscoveryMode 表示主机存活探测模式。
type DiscoveryMode int

const (
	// DiscoveryICMP 表示基于 ICMP Ping 的存活探测。
	DiscoveryICMP DiscoveryMode = iota
	// DiscoveryTCPSYN 表示基于 TCP SYN 半开连接的存活探测。
	DiscoveryTCPSYN
	// DiscoveryARP 表示基于 ARP 请求的存活探测（同子网）。
	DiscoveryARP
	// DiscoveryUDP 表示基于 UDP 探针的存活探测。
	DiscoveryUDP
)

// HostInfo 表示一台被探测主机的存活信息。
type HostInfo struct {
	// IP 表示目标主机 IP 地址。
	IP string
	// Alive 表示主机是否存活。
	Alive bool
	// RTT 表示探测往返时延。
	RTT time.Duration
	// MAC 表示识别到的 MAC 地址（ARP 模式下可能填充）。
	MAC string
	// Mode 表示本次探测使用的探测模式。
	Mode DiscoveryMode
}

// HostDiscovery 是主机存活探测器，按指定模式对目标主机进行存活判断。
type HostDiscovery struct {
	// mode 表示当前探测器使用的探测模式。
	mode DiscoveryMode
	// timeout 表示单次探测的超时时间。
	timeout time.Duration
}

// NewHostDiscovery 创建并返回一个新的主机存活探测器实例。
func NewHostDiscovery(mode DiscoveryMode) *HostDiscovery {
	return &HostDiscovery{
		mode:    mode,
		timeout: 3 * time.Second,
	}
}

// Discover 按当前探测器配置对指定目标进行存活探测，返回存活主机信息列表。
func (h *HostDiscovery) Discover(target string) ([]HostInfo, error) {
	// 骨架实现：返回空结果。
	return nil, nil
}
