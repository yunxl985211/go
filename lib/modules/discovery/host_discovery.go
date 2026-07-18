// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// host_discovery.go 实现主机存活探测：支持 ICMP Ping、TCP SYN 探测、ARP 扫描、UDP 探测四种模式。
// 定义 HostDiscoverer 类型与 Discover(target) ([]Host, error) 方法。
package discovery

import (
	"context"
	"time"
)

// ScanMode 表示主机探测使用的协议模式。
type ScanMode int

const (
	// ModeICMP 表示使用 ICMP Echo 进行存活探测（需 root 权限或 CAP_NET_RAW）。
	ModeICMP ScanMode = iota
	// ModeTCPSYN 表示使用 TCP SYN 半开探测，向目标端口发送 SYN 包。
	ModeTCPSYN
	// ModeARP 表示使用 ARP 请求进行二层存活探测（仅限同网段）。
	ModeARP
	// ModeUDP 表示使用 UDP 探测，依赖目标返回 ICMP 端口不可达判断存活。
	ModeUDP
)

// Host 表示探测到的存活主机信息。
type Host struct {
	// IP 主机 IP 地址（IPv4 或 IPv6）。
	IP string
	// MAC 主机 MAC 地址（仅 ARP 模式下有效）。
	MAC string
	// Hostname 主机名（通过反向 DNS 解析获得，可能为空）。
	Hostname string
	// OSGuess 操作系统粗略判断（如 Linux/Windows），由 OS 指纹模块细化。
	OSGuess string
	// RTT 往返时延（毫秒）。
	RTT time.Duration
	// Alive 表示主机是否存活。
	Alive bool
}

// HostDiscoverer 主机存活探测器，支持多种协议模式扫描目标网段或主机列表。
type HostDiscoverer struct {
	// Mode 选择的探测协议模式。
	Mode ScanMode
	// Targets 目标 IP / CIDR / 主机名列表。
	Targets []string
	// Ports TCP/UDP 模式下使用的探测端口列表。
	Ports []int
	// Timeout 单次探测超时时间。
	Timeout time.Duration
	// Concurrency 并发探测数。
	Concurrency int
	// ctx 用于支持扫描取消与超时控制。
	ctx context.Context
}

// NewHostDiscoverer 创建主机探测器实例，使用默认配置。
func NewHostDiscoverer(mode ScanMode, targets []string) *HostDiscoverer {
	// TODO: 初始化 HostDiscoverer，设置默认 Timeout 与 Concurrency
	return &HostDiscoverer{
		Mode:        mode,
		Targets:     targets,
		Timeout:     3 * time.Second,
		Concurrency: 100,
		ctx:        context.Background(),
	}
}

// Discover 执行主机存活探测，返回所有存活主机列表。
// 失败时返回错误与已发现的部分主机。
func (h *HostDiscoverer) Discover(target string) ([]Host, error) {
	// TODO: 根据 h.Mode 分派到 discoverICMP/discoverTCPSYN/discoverARP/discoverUDP
	// TODO: 使用 ants 协程池并发探测多目标
	// TODO: 汇总存活主机并去重，结果按 IP 排序
	_ = target
	return nil, nil
}

// discoverICMP 使用 ICMP Echo 探测单个目标存活状态。
func (h *HostDiscoverer) discoverICMP(ip string) (Host, error) {
	// TODO: 构造 ICMP Echo Request，发送并等待 Echo Reply
	// TODO: 记录 RTT 与 Alive 状态
	// TODO: 需要 root 权限或 CAP_NET_RAW 能力
	_ = ip
	return Host{}, nil
}

// discoverTCPSYN 使用 TCP SYN 半开探测判断主机存活。
func (h *HostDiscoverer) discoverTCPSYN(ip string, port int) (Host, error) {
	// TODO: 使用 gopacket 构造 SYN 包发送
	// TODO: 接收 SYN-ACK 或 RST 判断存活
	_ = ip
	_ = port
	return Host{}, nil
}

// discoverARP 使用 ARP 请求进行二层探测（限同网段）。
func (h *HostDiscoverer) discoverARP(ip string) (Host, error) {
	// TODO: 构造 ARP Request 通过原始套接字发送
	// TODO: 解析 ARP Reply 获取 MAC 地址
	_ = ip
	return Host{}, nil
}

// discoverUDP 使用 UDP 探测，根据 ICMP 端口不可达判断存活。
func (h *HostDiscoverer) discoverUDP(ip string, port int) (Host, error) {
	// TODO: 发送 UDP 数据包，监听 ICMP 不可达响应
	// TODO: 收到 ICMP 不可达说明主机存活但端口关闭
	_ = ip
	_ = port
	return Host{}, nil
}

// WithContext 注入 context 用于取消与超时控制。
func (h *HostDiscoverer) WithContext(ctx context.Context) *HostDiscoverer {
	// TODO: 替换内部 ctx 并返回 h
	if ctx == nil {
		return h
	}
	h.ctx = ctx
	return h
}

