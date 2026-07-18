// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// port_scanner.go 实现端口扫描器：支持全端口扫描与常用端口扫描，
// 实现 SYN 半开扫描、Connect 全连接扫描两种模式。
package discovery

import (
	"context"
	"net"
	"time"
)

// ScanType 表示端口扫描使用的具体方式。
type ScanType int

const (
	// ScanTypeSYN 表示 SYN 半开扫描，需 root 权限，速度较快且隐蔽。
	ScanTypeSYN ScanType = iota
	// ScanTypeConnect 表示 TCP 全连接扫描，无需特权，但易被目标日志记录。
	ScanTypeConnect
)

// PortState 表示端口扫描后的状态判定。
type PortState int

const (
	// PortStateOpen 表示端口开放。
	PortStateOpen PortState = iota
	// PortStateClosed 表示端口关闭。
	PortStateClosed
	// PortStateFiltered 表示端口被防火墙过滤，无法判断。
	PortStateFiltered
)

// PortInfo 表示扫描到的单个端口信息。
type PortInfo struct {
	// Port 端口号（1-65535）。
	Port int
	// State 端口状态。
	State PortState
	// Protocol 传输层协议（tcp/udp）。
	Protocol string
	// Service 初步判断的服务名称（如 http/ssh），由 service_fingerprint 细化。
	Service string
	// Banner 抓取到的服务 Banner 原始内容。
	Banner string
}

// PortScanner 端口扫描器，支持 SYN 与 Connect 两种扫描方式。
type PortScanner struct {
	// Host 目标主机 IP 或域名。
	Host string
	// Type 扫描方式（SYN / Connect）。
	Type ScanType
	// Ports 待扫描端口列表；为空时按 AllPorts 配置决定全端口或常用端口。
	Ports []int
	// AllPorts 为 true 时扫描 1-65535 全部端口。
	AllPorts bool
	// CommonPorts 为 true 时仅扫描常用端口（Top 1000）。
	CommonPorts bool
	// Timeout 单端口探测超时。
	Timeout time.Duration
	// Concurrency 并发扫描数。
	Concurrency int
	// ctx 用于支持取消与超时控制。
	ctx context.Context
}

// NewPortScanner 创建端口扫描器实例，默认使用 Connect 全连接模式。
func NewPortScanner(host string, scanType ScanType) *PortScanner {
	// TODO: 初始化 PortScanner，设置默认 Timeout 与 Concurrency
	return &PortScanner{
		Host:        host,
		Type:        scanType,
		Timeout:     2 * time.Second,
		Concurrency: 200,
		ctx:         context.Background(),
	}
}

// Scan 执行端口扫描，返回扫描到的端口信息列表。
// 若 AllPorts=true 则扫描 1-65535；若 CommonPorts=true 则扫描内置 Top 端口表。
func (p *PortScanner) Scan() ([]PortInfo, error) {
	// TODO: 根据 AllPorts/CommonPorts/Ports 决定端口集合
	// TODO: 使用 ants 协程池并发扫描
	// TODO: 按 ScanType 分派到 scanSYN 或 scanConnect
	return nil, nil
}

// scanConnect 使用 net.Dial 进行 TCP 全连接扫描。
func (p *PortScanner) scanConnect(port int) (PortInfo, error) {
	// TODO: net.DialTimeout("tcp", addr, Timeout)
	// TODO: 连接成功表示 Open，连接被拒表示 Closed，超时表示 Filtered
	addr := net.JoinHostPort(p.Host, itoa(port))
	conn, err := net.DialTimeout("tcp", addr, p.Timeout)
	if err != nil {
		// TODO: 区分拒绝与超时返回对应 PortState
		return PortInfo{Port: port, State: PortStateClosed}, nil
	}
	_ = conn.Close()
	return PortInfo{Port: port, State: PortStateOpen, Protocol: "tcp"}, nil
}

// scanSYN 使用 gopacket 构造 SYN 包进行半开扫描。
func (p *PortScanner) scanSYN(port int) (PortInfo, error) {
	// TODO: 构造 TCP SYN 包通过 raw socket 发送
	// TODO: 接收 SYN-ACK 判定 Open，接收 RST 判定 Closed
	// TODO: 需要 root 权限或 CAP_NET_RAW
	_ = port
	return PortInfo{}, nil
}

// commonPortList 返回内置的 Top 1000 常用端口列表。
func commonPortList() []int {
	// TODO: 维护常用端口表（如 21/22/23/25/53/80/110/143/443/445/...）
	return []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443}
}

// itoa 将整数转为字符串（避免引入 strconv 形成额外依赖差异）。
func itoa(n int) string {
	// TODO: 简单实现整数转字符串，或直接复用 strconv.Itoa
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// WithContext 注入 context 用于取消与超时控制。
func (p *PortScanner) WithContext(ctx context.Context) *PortScanner {
	// TODO: 替换内部 ctx 并返回 p
	if ctx == nil {
		return p
	}
	p.ctx = ctx
	return p
}

