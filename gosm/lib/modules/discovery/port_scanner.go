// Package discovery: port_scanner.go 端口扫描器。
// 支持 TCP Connect 扫描（通用）和 SYN 扫描（需 raw socket 权限，平台相关）。
package discovery

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PortResult 端口扫描结果
type PortResult struct {
	IP       string
	Port     int
	Open     bool
	Service  string
	Banner   string
	Protocol string
}

// PortScanner 端口扫描器
type PortScanner struct {
	Timeout     time.Duration
	Concurrency int
}

// NewPortScanner 创建端口扫描器
func NewPortScanner(timeout time.Duration, concurrency int) *PortScanner {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 100
	}
	return &PortScanner{
		Timeout:     timeout,
		Concurrency: concurrency,
	}
}

// Scan 扫描指定 IP 的端口列表
func (s *PortScanner) Scan(ctx context.Context, ip string, ports []int) []PortResult {
	results := make([]PortResult, len(ports))
	sem := make(chan struct{}, s.Concurrency)
	var wg sync.WaitGroup

	for i, port := range ports {
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = s.scanPort(ctx, ip, p)
		}(i, port)
	}
	wg.Wait()
	return results
}

// scanPort 扫描单个端口
func (s *PortScanner) scanPort(ctx context.Context, ip string, port int) PortResult {
	result := PortResult{
		IP:       ip,
		Port:     port,
		Protocol: "tcp",
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, s.Timeout)
	if err != nil {
		result.Open = false
		return result
	}
	defer conn.Close()
	result.Open = true

	// 尝试抓取 banner
	result.Banner = grabBanner(conn, 2*time.Second)
	result.Service = guessService(port, result.Banner)
	return result
}

// grabBanner 抓取服务 banner
func grabBanner(conn net.Conn, timeout time.Duration) string {
	// 设置读取超时
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		// 一些服务需要先发送数据才返回 banner
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err = conn.Read(buf)
		if err != nil {
			return ""
		}
	}
	return strings.TrimSpace(string(buf[:n]))
}

// guessService 根据端口号和 banner 猜测服务
func guessService(port int, banner string) string {
	// 优先根据 banner 识别
	bannerLower := strings.ToLower(banner)
	if strings.Contains(bannerLower, "ssh") {
		return "ssh"
	}
	if strings.Contains(bannerLower, "ftp") || strings.Contains(bannerLower, "vsftpd") {
		return "ftp"
	}
	if strings.Contains(bannerLower, "smtp") {
		return "smtp"
	}
	if strings.Contains(bannerLower, "mysql") {
		return "mysql"
	}
	if strings.Contains(bannerLower, "redis") {
		return "redis"
	}
	if strings.Contains(bannerLower, "http") {
		return "http"
	}
	if strings.Contains(bannerLower, "nginx") || strings.Contains(bannerLower, "apache") {
		return "http"
	}

	// 根据端口号
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25, 465, 587:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080, 8000, 8443, 8888:
		return "http"
	case 110, 995:
		return "pop3"
	case 143, 993:
		return "imap"
	case 443:
		return "https"
	case 445:
		return "smb"
	case 1433:
		return "mssql"
	case 1521:
		return "oracle"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgresql"
	case 5900:
		return "vnc"
	case 6379:
		return "redis"
	case 9200:
		return "elasticsearch"
	case 11211:
		return "memcached"
	case 27017:
		return "mongodb"
	default:
		return "unknown"
	}
}

// ParsePortRange 解析端口范围字符串 "1-1000" 或 "80,443,8080"
func ParsePortRange(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty port range")
	}

	var ports []int
	parts := strings.Split(s, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid start port: %s", rangeParts[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid end port: %s", rangeParts[1])
			}
			if start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("port range out of bounds: %d-%d", start, end)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port out of range: %d", p)
			}
			ports = append(ports, p)
		}
	}
	return ports, nil
}

// TopPorts 返回 Top N 常用端口
func TopPorts(n int) []int {
	top := []int{
		21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
		465, 514, 587, 631, 873, 990, 993, 995, 1080, 1433, 1521,
		2049, 2181, 2375, 2376, 3000, 3306, 3389, 3690, 4443, 5000,
		5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 7002, 8000,
		8080, 8081, 8088, 8089, 8443, 8888, 9000, 9090, 9200, 9300,
		10000, 10250, 11211, 15672, 27017, 28017, 50070,
	}
	if n <= 0 || n > len(top) {
		return top
	}
	return top[:n]
}
