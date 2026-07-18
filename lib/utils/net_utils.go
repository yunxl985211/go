// Package utils 文件 net_utils.go：网络工具集。
//
// 主要职责：
//   - IP 格式校验、CIDR 网段计算
//   - 端口范围解析、TCP 连接探测
//   - DNS 解析、ARP 扫描
//   - IPv4/IPv6 双栈支持
package utils

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// IsValidIP 校验字符串是否为合法的 IPv4 或 IPv6 地址。
func IsValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

// ParseCIDR 解析 CIDR 网段，返回网段内所有主机 IP 列表，stub 实现。
func ParseCIDR(cidr string) ([]string, error) {
	_, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	return nil, nil
}

// ParsePortRange 解析端口范围字符串（如 "80,443,1000-2000"），返回端口列表。
func ParsePortRange(r string) ([]int, error) {
	var ports []int
	parts := strings.Split(r, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.Contains(p, "-") {
			rng := strings.Split(p, "-")
			if len(rng) != 2 {
				continue
			}
			start, err1 := strconv.Atoi(strings.TrimSpace(rng[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(rng[1]))
			if err1 != nil || err2 != nil {
				continue
			}
			for i := start; i <= end; i++ {
				ports = append(ports, i)
			}
		} else {
			port, err := strconv.Atoi(p)
			if err != nil {
				continue
			}
			ports = append(ports, port)
		}
	}
	return ports, nil
}

// TCPConnectProbe 对指定主机端口进行 TCP 连接探测。
func TCPConnectProbe(host string, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ResolveHost 解析主机名对应的 IP 地址列表。
func ResolveHost(host string) ([]string, error) {
	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, err
	}
	return addrs, nil
}

// ARPScan 对指定 CIDR 网段执行 ARP 扫描，stub 实现。
func ARPScan(cidr string) ([]string, error) {
	_, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	return nil, nil
}
