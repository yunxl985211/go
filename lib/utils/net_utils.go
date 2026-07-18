// Package utils 中的 net_utils.go 文件提供网络层基础工具集。
// 包含 IP 格式校验、CIDR 网段计算、端口范围解析、TCP 连接探测、
// DNS 解析、ARP 扫描等能力，全面支持 IPv4 与 IPv6 双栈环境。
package utils

import (
	"net"
	"time"
)

// IPFamily 表示 IP 地址族类型。
type IPFamily int

const (
	// IPFamilyIPv4 表示 IPv4 地址族。
	IPFamilyIPv4 IPFamily = iota
	// IPFamilyIPv6 表示 IPv6 地址族。
	IPFamilyIPv6
)

// PortRange 表示端口范围。
type PortRange struct {
	Start int // 起始端口
	End   int // 结束端口（含）
}

// TCPProbeResult 表示 TCP 连接探测结果。
type TCPProbeResult struct {
	Host    string        // 目标主机
	Port    int           // 目标端口
	Open    bool          // 是否开放
	Latency time.Duration // 连接耗时
	Error   error         // 探测错误
}

// IsIPv4 判断字符串是否为合法 IPv4 地址。
func IsIPv4(ip string) bool {
	// TODO: 使用 net.ParseIP 解析并判断是否为 IPv4
	return false
}

// IsIPv6 判断字符串是否为合法 IPv6 地址。
func IsIPv6(ip string) bool {
	// TODO: 使用 net.ParseIP 解析并判断是否为 IPv6
	return false
}

// GetIPFamily 返回 IP 地址所属地址族。
func GetIPFamily(ip string) IPFamily {
	// TODO: 调用 IsIPv4/IsIPv6 判断，返回对应 IPFamily
	return IPFamilyIPv4
}

// ParseCIDR 解析 CIDR 字符串并返回 IPNet 对象。
func ParseCIDR(cidr string) (*net.IPNet, error) {
	// TODO: 调用 net.ParseCIDR 解析，校验合法性
	return nil, nil
}

// CIDRHosts 枚举 CIDR 网段内所有可用主机 IP（排除网络地址与广播地址）。
func CIDRHosts(cidr string) ([]string, error) {
	// TODO: 解析 CIDR，遍历网段返回主机 IP 列表，
	//  对 /31 /32 等特殊掩码做兼容处理
	return nil, nil
}

// ParsePortRange 解析端口范围字符串，支持 "80"、"80-100"、"80,443,8080" 等格式。
func ParsePortRange(expr string) ([]PortRange, error) {
	// TODO: 解析逗号分隔的端口或端口范围，
	//  校验端口合法性（1-65535），返回 PortRange 切片
	return nil, nil
}

// ExpandPorts 将端口范围列表展开为完整端口列表。
func ExpandPorts(ranges []PortRange) []int {
	// TODO: 遍历 ranges，逐个展开为端口列表并去重
	return nil
}

// TCPProbe 探测目标主机的指定端口是否开放 TCP 连接。
func TCPProbe(host string, port int, timeout time.Duration) TCPProbeResult {
	// TODO: 使用 net.DialTimeout 探测 TCP 连接，
	//  记录耗时与错误，返回 TCPProbeResult
	return TCPProbeResult{}
}

// BatchTCPProbe 批量并发探测多个主机的多个端口。
func BatchTCPProbe(hosts []string, ports []int, timeout time.Duration, concurrency int) []TCPProbeResult {
	// TODO: 使用 ants 协程池并发探测，控制最大并发数，
	//  收集所有探测结果返回
	return nil
}

// ResolveDNS 解析域名对应的 IP 列表，支持指定地址族过滤。
func ResolveDNS(domain string, family IPFamily) ([]string, error) {
	// TODO: 调用 net.LookupIP 解析域名，
	//  按地址族过滤返回 IPv4 或 IPv6 地址
	return nil, nil
}

// ReverseDNS 对指定 IP 执行反向 DNS 解析。
func ReverseDNS(ip string) ([]string, error) {
	// TODO: 调用 net.LookupAddr 执行反向解析
	return nil, nil
}

// ARPScan 在指定网络接口上执行 ARP 扫描，发现同网段存活主机。
func ARPScan(iface string, cidr string) ([]string, error) {
	// TODO: 使用 gopacket 打开网络接口，
	//  构造 ARP 请求包广播发送，收集响应中的 IP 列表
	return nil, nil
}

// IsHostAlive 综合判断主机是否存活（ICMP/TCP/ARP 多策略）。
func IsHostAlive(host string, timeout time.Duration) bool {
	// TODO: 优先 ICMP 探测，失败后尝试常用端口 TCP 探测，
	//  返回是否存活
	return false
}
