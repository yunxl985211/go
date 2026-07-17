package utils

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ExpandTargets 把用户输入的目标列表展开为具体的主机 IP 列表。
// 支持：单 IP / 主机名 / CIDR 网段 / IP 范围 (a.b.c.d-a.b.c.e)。
// 主机名会原样保留（由调用方按需 DNS 解析）。
func ExpandTargets(inputs []string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, raw := range inputs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		hosts, err := expandOne(raw)
		if err != nil {
			return nil, fmt.Errorf("目标 %q 解析失败: %w", raw, err)
		}
		for _, h := range hosts {
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out, nil
}

func expandOne(raw string) ([]string, error) {
	// CIDR
	if strings.Contains(raw, "/") {
		_, ipnet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, err
		}
		return expandCIDR(ipnet), nil
	}
	// 范围 a.b.c.d-a.b.c.e
	if strings.Contains(raw, "-") && !strings.Contains(raw, ":") {
		parts := strings.SplitN(raw, "-", 2)
		startIP := net.ParseIP(strings.TrimSpace(parts[0]))
		endIP := net.ParseIP(strings.TrimSpace(parts[1]))
		if startIP != nil && endIP != nil {
			return expandRange(startIP, endIP)
		}
	}
	// 单个 IP 或主机名
	return []string{raw}, nil
}

func expandCIDR(ipnet *net.IPNet) []string {
	if ipnet.IP.To4() == nil {
		return []string{ipnet.IP.String()}
	}
	network := ipnet.IP.To4().Mask(ipnet.Mask)
	ones, bits := ipnet.Mask.Size()
	if bits == 0 {
		return []string{network.String()}
	}
	hostBits := bits - ones
	count := uint64(1) << hostBits
	// 限制单网段最多展开 65536 个，避免误输入 /8 导致爆炸
	if count > 65536 {
		count = 65536
	}
	start := ipToUint32(network)
	out := make([]string, 0, count)
	for i := uint64(0); i < count; i++ {
		out = append(out, uint32ToIP(start+uint32(i)))
	}
	return out
}

func expandRange(start, end net.IP) ([]string, error) {
	s := start.To4()
	e := end.To4()
	if s == nil || e == nil {
		return nil, fmt.Errorf("仅支持 IPv4 范围")
	}
	si := ipToUint32(s)
	ei := ipToUint32(e)
	if si > ei {
		si, ei = ei, si
	}
	if ei-si > 65536 {
		return nil, fmt.Errorf("IP 范围过大（超过 65536）")
	}
	var out []string
	for v := si; v <= ei; v++ {
		out = append(out, uint32ToIP(v))
	}
	return out, nil
}

func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uint32ToIP(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// ParsePortSpec 解析端口规格字符串为端口列表。
// 支持：80,443,8080 / 20-25 / 80,1000-2000,3306
func ParsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	seen := make(map[int]struct{})
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ends := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(ends[0]))
			if err != nil {
				return nil, fmt.Errorf("非法端口: %s", ends[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(ends[1]))
			if err != nil {
				return nil, fmt.Errorf("非法端口: %s", ends[1])
			}
			if start > end {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				if p < 1 || p > 65535 {
					continue
				}
				if _, ok := seen[p]; ok {
					continue
				}
				seen[p] = struct{}{}
				out = append(out, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("非法端口: %s", part)
		}
		if p < 1 || p > 65535 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out, nil
}

// TopPorts 返回前 N 个最常开放的端口（按内置端口服务表的顺序）。
// n<=0 或 n>len(builtin) 时返回全部内置端口。
func TopPorts(n int) []int {
	all := PortServices()
	if n <= 0 || n > len(all) {
		out := make([]int, len(all))
		for i, ps := range all {
			out[i] = ps.Port
		}
		return out
	}
	out := make([]int, n)
	for i := 0; i < n; i++ {
		out[i] = all[i].Port
	}
	return out
}

// ResolveHost 把主机名解析为 IP（解析失败时保留主机名）。
func ResolveHost(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return host
	}
	return ips[0].String()
}

// TCPConnectProbe 对目标 host:port 进行一次 TCP connect 探测。
// 返回是否开放。用于端口扫描器（Connect 模式）。
func TCPConnectProbe(host string, port int, timeoutMs int) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: time.Duration(timeoutMs) * time.Millisecond}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// GrabBanner 在 TCP 连接建立后读取服务 Banner。
// 对部分服务（如 HTTP）需要主动发一个请求触发响应。
func GrabBanner(host string, port int, timeoutMs int, probe string) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: time.Duration(timeoutMs) * time.Millisecond}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(timeoutMs) * time.Millisecond))
	if probe != "" {
		_, _ = conn.Write([]byte(probe))
	}
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	return strings.TrimSpace(string(buf[:n]))
}
