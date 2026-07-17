package utils

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ParsePortRange 解析端口范围字符串，返回端口列表
// 支持："80,443,8080"、"1-1000"、"1-100;8080"、"80,100-200"
func ParsePortRange(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	s = strings.ReplaceAll(s, ";", ",")
	parts := strings.Split(s, ",")
	seen := make(map[int]struct{})
	var out []int
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			rng := strings.SplitN(p, "-", 2)
			if len(rng) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", p)
			}
			start, err := strconv.Atoi(strings.TrimSpace(rng[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port start: %s", rng[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(rng[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port end: %s", rng[1])
			}
			if start > end {
				start, end = end, start
			}
			if start < 1 || end > 65535 {
				return nil, fmt.Errorf("port out of range: %d-%d", start, end)
			}
			for i := start; i <= end; i++ {
				if _, ok := seen[i]; !ok {
					seen[i] = struct{}{}
					out = append(out, i)
				}
			}
		} else {
			port, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", p)
			}
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("port out of range: %d", port)
			}
			if _, ok := seen[port]; !ok {
				seen[port] = struct{}{}
				out = append(out, port)
			}
		}
	}
	return out, nil
}

// ParseCIDR 解析 CIDR 并返回所有 IP
// 支持 "192.168.1.0/24"、"192.168.1.1"、"192.168.1.1-50"（最后一段范围）
func ParseCIDR(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	// 单个 IP
	if strings.Contains(s, "/") {
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("parse cidr: %w", err)
		}
		return cidrIPs(ipnet), nil
	}
	// 最后一段范围：192.168.1.1-50
	if idx := strings.LastIndex(s, "."); idx > 0 {
		last := s[idx+1:]
		if rngIdx := strings.Index(last, "-"); rngIdx > 0 {
			startStr := last[:rngIdx]
			endStr := last[rngIdx+1:]
			start, err := strconv.Atoi(startStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range start: %s", startStr)
			}
			end, err := strconv.Atoi(endStr)
			if err != nil {
				// 192.168.1.1-192.168.1.50 形式
				if strings.Count(endStr, ".") == 3 {
					ipStart := net.ParseIP(s[:idx+1]+startStr)
					ipEnd := net.ParseIP(endStr)
					if ipStart == nil || ipEnd == nil {
						return nil, fmt.Errorf("invalid ip range: %s-%s", s[:idx+1]+startStr, endStr)
					}
					return ipRange(ipStart, ipEnd)
				}
				return nil, fmt.Errorf("invalid range end: %s", endStr)
			}
			if start > end {
				start, end = end, start
			}
			prefix := s[:idx+1]
			var out []string
			for i := start; i <= end; i++ {
				out = append(out, fmt.Sprintf("%s%d", prefix, i))
			}
			return out, nil
		}
	}
	// 单 IP
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("invalid ip: %s", s)
	}
	return []string{s}, nil
}

// cidrIPs 展开 CIDR 内所有 IP
func cidrIPs(ipnet *net.IPNet) []string {
	if ipnet == nil {
		return nil
	}
	// 仅处理 IPv4
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return nil
	}
	mask := binary.BigEndian.Uint32(ipnet.Mask)
	start := binary.BigEndian.Uint32(ip4) & mask
	broadcast := start | ^mask
	var out []string
	for i := start; i <= broadcast; i++ {
		if i == start || i == broadcast {
			// 跳过网络号与广播地址
			continue
		}
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, i)
		out = append(out, net.IP(b).String())
	}
	return out
}

// ipRange 返回 [start, end] 闭区间内所有 IP（仅 IPv4）
func ipRange(start, end net.IP) ([]string, error) {
	s := start.To4()
	e := end.To4()
	if s == nil || e == nil {
		return nil, errors.New("only ipv4 range supported")
	}
	si := binary.BigEndian.Uint32(s)
	ei := binary.BigEndian.Uint32(e)
	if si > ei {
		si, ei = ei, si
	}
	var out []string
	for i := si; i <= ei; i++ {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, i)
		out = append(out, net.IP(b).String())
	}
	return out, nil
}

// ParseTarget 解析目标字符串，自动识别 IP / IP 段 / 域名 / URL
// 返回标准化后的目标列表
func ParseTarget(target string) ([]TargetInfo, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, nil
	}
	// URL 形式
	if strings.HasPrefix(strings.ToLower(target), "http://") ||
		strings.HasPrefix(strings.ToLower(target), "https://") {
		return []TargetInfo{{Raw: target, Type: TargetTypeURL, Value: target}}, nil
	}
	// CIDR / IP 段 / 单 IP
	if strings.ContainsAny(target, "/-") || isPureIP(target) {
		ips, err := ParseCIDR(target)
		if err != nil {
			return nil, err
		}
		out := make([]TargetInfo, 0, len(ips))
		for _, ip := range ips {
			out = append(out, TargetInfo{Raw: target, Type: TargetTypeIP, Value: ip})
		}
		return out, nil
	}
	// 域名
	return []TargetInfo{{Raw: target, Type: TargetTypeDomain, Value: target}}, nil
}

// TargetInfo 目标信息
type TargetInfo struct {
	Raw   string
	Type  TargetType
	Value string
}

// TargetType 目标类型
type TargetType string

const (
	TargetTypeIP     TargetType = "ip"
	TargetTypeDomain TargetType = "domain"
	TargetTypeURL    TargetType = "url"
)

// isPureIP 判断字符串是否为合法 IP
func isPureIP(s string) bool {
	return net.ParseIP(s) != nil
}

// IsPrivateIP 判断是否为私网 IP
func IsPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() {
		return true
	}
	return false
}

// ResolveHost 解析主机名为 IP
func ResolveHost(host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	return out, nil
}

// TCPProbe TCP 端口探测，返回是否开放与 banner
func TCPProbe(ip string, port int, timeout time.Duration) (bool, string, error) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, "", nil
	}
	defer conn.Close()
	// 尝试读取 banner
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	banner := ""
	if n > 0 {
		banner = strings.TrimSpace(string(buf[:n]))
	}
	return true, banner, nil
}

// BannerGrab 主动获取服务 banner（发送探测包后读取响应）
func BannerGrab(ip string, port int, probe []byte, timeout time.Duration) (string, error) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if probe != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(probe); err != nil {
			return "", err
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var buf bytes.Buffer
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			break
		}
		if buf.Len() > 8192 {
			break
		}
	}
	return strings.TrimSpace(buf.String()), nil
}

// CommonPorts 常用端口列表
var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 110, 135, 139, 143, 443, 445,
	465, 587, 873, 1080, 1433, 1521, 2049, 2181, 2375, 2376,
	3306, 3389, 5432, 5900, 5984, 6379, 6443, 7001, 7002,
	8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300,
	11211, 27017, 50070,
}

// TopPorts Top N 端口（基于 nmap top-1000 的常用子集）
var TopPorts = []int{
	80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
	143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
	1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
	10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
	26, 1433, 49152, 2002, 5000, 137, 6666, 3306, 4444, 515,
}
