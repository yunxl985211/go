// Package utils: net_utils.go 提供 IP 范围解析、IP 验证等网络相关工具。
package utils

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParseIPRange 解析 IP 范围字符串，返回所有 IP 列表。
// 支持：单 IP "192.168.1.1"、CIDR "192.168.1.0/24"、短横线范围 "192.168.1.1-50" 或 "192.168.1.1-192.168.1.5"
func ParseIPRange(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty input")
	}

	// CIDR
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR: %w", err)
		}
		return cidrToIPs(ipNet), nil
	}

	// 范围
	if strings.Contains(s, "-") {
		return parseHyphenRange(s)
	}

	// 单 IP
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP: %s", s)
	}
	return []string{s}, nil
}

// parseHyphenRange 解析 "192.168.1.1-50" 或 "192.168.1.1-192.168.1.5" 形式
func parseHyphenRange(s string) ([]string, error) {
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return nil, errors.New("invalid range format")
	}
	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	startIP := net.ParseIP(startStr)
	if startIP == nil {
		return nil, fmt.Errorf("invalid start IP: %s", startStr)
	}
	startIPv4 := startIP.To4()
	if startIPv4 == nil {
		return nil, errors.New("only IPv4 supported")
	}

	// 判断 endStr 是数字还是 IP
	var endIPv4 net.IP
	if !strings.Contains(endStr, ".") {
		// 数字形式，仅替换最后一段
		n, err := strconv.Atoi(endStr)
		if err != nil {
			return nil, fmt.Errorf("invalid end number: %s", endStr)
		}
		lastOctet := int(startIPv4[3])
		if n < lastOctet || n > 255 {
			return nil, fmt.Errorf("end number out of range: %d", n)
		}
		endIPv4 = make(net.IP, 4)
		copy(endIPv4, startIPv4)
		endIPv4[3] = byte(n)
	} else {
		endIP := net.ParseIP(endStr)
		if endIP == nil {
			return nil, fmt.Errorf("invalid end IP: %s", endStr)
		}
		endIPv4 = endIP.To4()
		if endIPv4 == nil {
			return nil, errors.New("only IPv4 supported")
		}
		// 校验前三段必须相同
		for i := 0; i < 3; i++ {
			if startIPv4[i] != endIPv4[i] {
				return nil, errors.New("range start and end must be in same /24")
			}
		}
		if endIPv4[3] < startIPv4[3] {
			return nil, errors.New("end IP must be >= start IP")
		}
	}

	var result []string
	startInt := int(startIPv4[3])
	endInt := int(endIPv4[3])
	for i := startInt; i <= endInt; i++ {
		ip := make(net.IP, 4)
		copy(ip, startIPv4)
		ip[3] = byte(i)
		result = append(result, ip.String())
	}
	return result, nil
}

// cidrToIPs 将 CIDR 展开为 IP 列表（限制最大 65536 防止过大）
func cidrToIPs(ipNet *net.IPNet) []string {
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		// IPv6 - 仅返回网络地址
		return []string{ipNet.IP.String()}
	}
	hostBits := bits - ones
	if hostBits > 16 {
		// 超过 65536 个 IP，仅返回网络地址防止 OOM
		return []string{ipNet.IP.String()}
	}

	count := 1 << hostBits
	ip := ipNet.IP.To4()
	if ip == nil {
		return []string{ipNet.IP.String()}
	}

	result := make([]string, 0, count)
	base := int(ip[0])<<24 | int(ip[1])<<16 | int(ip[2])<<8 | int(ip[3])
	mask := 0xFFFFFFFF << hostBits
	start := base & mask
	for i := 0; i < count; i++ {
		val := start | i
		ipStr := fmt.Sprintf("%d.%d.%d.%d",
			(val>>24)&0xFF, (val>>16)&0xFF, (val>>8)&0xFF, val&0xFF)
		result = append(result, ipStr)
	}
	return result
}

// IsValidIP 验证字符串是否为合法 IPv4/IPv6
func IsValidIP(s string) bool {
	return net.ParseIP(s) != nil
}

// IsPrivateIP 判断是否为私有 IP 地址
func IsPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 10:
			return true
		case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		}
	}
	return false
}
