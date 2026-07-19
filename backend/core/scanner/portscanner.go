// portscanner.go 提供端口扫描器 PortScanner,封装 TCP 全连接、SYN 半连接、
// UDP 与 Top-N 端口扫描,支持并发控制与超时管理。
//
// 跨平台说明:
//   - ScanSYN 在 Linux 下使用 ip4:tcp raw socket 发送 SYN 包,
//     需要 CAP_NET_RAW 或 root 权限;权限不足或非 Linux 平台自动降级为
//     ScanTCP 全连接扫描(由 portscanner_syn_other.go 实现)。
//   - ScanTCP / ScanUDP / ScanTopPorts 在所有平台均可用。
//
// 所有扫描方法对网络错误零 panic:失败端口被跳过,不阻塞整体扫描流程。
package scanner

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/network"
)

// 默认端口扫描超时与并发数。
const (
	defaultPortScanTimeout    = 3 * time.Second
	defaultPortScanConc       = 50
	maxPortScanConc           = 1024
	bannerReadTimeout         = 1500 * time.Millisecond
	bannerMaxBytes             = 256
	udpProbePayload            = "\x00"
)

// OpenPort 描述一个被发现的开放端口及其初步服务信息。
type OpenPort struct {
	// Port 端口号(1-65535)。
	Port int
	// Protocol 传输层协议: tcp 或 udp。
	Protocol string
	// Service 初步服务名(基于端口推断),如 "http"、"ssh"。
	// 由端口到默认服务的映射表推导,不依赖指纹库。
	Service string
	// Banner 抓取到的服务 banner,未抓取到时为空。
	Banner string
}

// PortScanner 是无影扫描器的端口扫描器,封装多种扫描方式与并发控制。
//
// PortScanner 自身不可变(除 logger 引用),可被并发安全调用,
// 但建议每个扫描任务使用独立实例以便隔离超时与并发上下文。
type PortScanner struct {
	// dialer 共享的网络拨号器,用于 TCP/UDP 探测;为 nil 时使用 net.Dialer。
	dialer *network.Dialer
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// timeout 单次端口探测超时,<=0 时使用 defaultPortScanTimeout。
	timeout time.Duration
	// concurrency 最大并发数,<=0 时使用 defaultPortScanConc。
	concurrency int
}

// NewPortScanner 创建一个新的 PortScanner。
// dialer 可为 nil,此时回退到标准 net.Dialer。
// log 为 nil 时使用 logger.Default()。
// timeout<=0 时使用 defaultPortScanTimeout;concurrency<=0 时使用 defaultPortScanConc。
func NewPortScanner(dialer *network.Dialer, log *logger.Hub, timeout time.Duration, concurrency int) *PortScanner {
	if log == nil {
		log = logger.Default()
	}
	if timeout <= 0 {
		timeout = defaultPortScanTimeout
	}
	if concurrency <= 0 {
		concurrency = defaultPortScanConc
	}
	if concurrency > maxPortScanConc {
		concurrency = maxPortScanConc
	}
	return &PortScanner{
		dialer:      dialer,
		logger:      log,
		timeout:     timeout,
		concurrency: concurrency,
	}
}

// ScanTCP 对 host 的指定端口执行 TCP 全连接扫描,返回开放端口列表。
// 并发度受 PortScanner.concurrency 限制;每个端口独立超时。
// host 可为 IP 或域名。返回切片按端口升序排列。
func (s *PortScanner) ScanTCP(host string, ports []int) []OpenPort {
	if len(ports) == 0 {
		return nil
	}
	sem := make(chan struct{}, s.concurrency)
	var mu sync.Mutex
	var results []OpenPort
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(ports))*s.timeout/8+s.timeout)
	defer cancel()
	for _, port := range ports {
		select {
		case <-ctx.Done():
			wg.Wait()
			mu.Lock()
			defer mu.Unlock()
			return sortOpenPorts(results)
		default:
		}
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if s.probeTCPPort(ctx, host, p) {
				op := OpenPort{
					Port:     p,
					Protocol: "tcp",
					Service:  guessServiceByPort(p),
				}
				op.Banner = s.grabBannerSafe(host, p)
				mu.Lock()
				results = append(results, op)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return sortOpenPorts(results)
}

// ScanSYN 对 host 的指定端口执行 SYN 半连接扫描。
// 仅在 Linux 且具备 CAP_NET_RAW/root 权限时可用;否则自动降级为 ScanTCP。
// 返回切片按端口升序排列。
func (s *PortScanner) ScanSYN(host string, ports []int) []OpenPort {
	return s.scanSYNPlatform(host, ports)
}

// ScanUDP 对 host 的指定端口执行 UDP 扫描。
// 向每个端口发送一个空字节探针,等待响应或超时;有响应视为开放。
// 注意: UDP 无连接,无响应的端口可能是开放也可能是过滤,本实现仅返回明确开放的端口。
// 返回切片按端口升序排列。
func (s *PortScanner) ScanUDP(host string, ports []int) []OpenPort {
	if len(ports) == 0 {
		return nil
	}
	sem := make(chan struct{}, s.concurrency)
	var mu sync.Mutex
	var results []OpenPort
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(ports))*s.timeout/4+s.timeout)
	defer cancel()
	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if s.probeUDPPort(ctx, host, p) {
				mu.Lock()
				results = append(results, OpenPort{
					Port:     p,
					Protocol: "udp",
					Service:  guessServiceByPort(p),
				})
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return sortOpenPorts(results)
}

// ScanTopPorts 扫描 host 的 Top N 常用端口(默认从内置 topPorts 中取前 N 个)。
// N<=0 时使用 100;N>len(topPorts) 时仅扫描 len(topPorts) 个。
// 返回切片按端口升序排列。
func (s *PortScanner) ScanTopPorts(host string, topN int) []OpenPort {
	if topN <= 0 {
		topN = 100
	}
	if topN > len(topPorts) {
		topN = len(topPorts)
	}
	ports := make([]int, topN)
	copy(ports, topPorts[:topN])
	return s.ScanTCP(host, ports)
}

// probeTCPPort 尝试对 host:port 建立 TCP 连接,成功返回 true。
func (s *PortScanner) probeTCPPort(ctx context.Context, host string, port int) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if s.dialer != nil {
		conn, err = s.dialer.DialContext(dctx, "tcp", addr)
	} else {
		var d net.Dialer
		d.Timeout = s.timeout
		conn, err = d.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// probeUDPPort 向 host:port 发送 UDP 探针,有响应返回 true。
func (s *PortScanner) probeUDPPort(ctx context.Context, host string, port int) bool {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if s.dialer != nil {
		conn, err = s.dialer.DialContext(dctx, "udp", addr)
	} else {
		var d net.Dialer
		d.Timeout = s.timeout
		conn, err = d.DialContext(dctx, "udp", addr)
	}
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	// 设置读写超时。
	deadline := time.Now().Add(s.timeout)
	_ = conn.SetWriteDeadline(deadline)
	_, err = conn.Write([]byte(udpProbePayload))
	if err != nil {
		return false
	}
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	return err == nil && n > 0
}

// grabBannerSafe 抓取 TCP 服务的 banner,失败返回空字符串。
// 仅在端口扫描通过后调用,失败不影响主流程。
func (s *PortScanner) grabBannerSafe(host string, port int) string {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var conn net.Conn
	var err error
	if s.dialer != nil {
		conn, err = s.dialer.Dial("tcp", addr)
	} else {
		var d net.Dialer
		d.Timeout = s.timeout
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(bannerReadTimeout))
	buf := make([]byte, bannerMaxBytes)
	n, _ := conn.Read(buf)
	if n <= 0 {
		// 部分服务(如 HTTP)需要主动发送请求才会响应。
		_ = conn.SetWriteDeadline(time.Now().Add(bannerReadTimeout))
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(bannerReadTimeout))
		n, _ = conn.Read(buf)
	}
	if n <= 0 {
		return ""
	}
	banner := string(buf[:n])
	// 去除尾部换行符。
	banner = strings.TrimRight(strings.TrimRight(strings.TrimSpace(banner), "\n"), "\r")
	if len(banner) > bannerMaxBytes {
		banner = banner[:bannerMaxBytes]
	}
	return banner
}

// guessServiceByPort 按端口推断服务名,未匹配返回 "unknown"。
func guessServiceByPort(port int) string {
	switch port {
	case 80, 8080, 8000, 8888:
		return "http"
	case 443, 8443:
		return "https"
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25, 465, 587:
		return "smtp"
	case 110, 995:
		return "pop3"
	case 143, 993:
		return "imap"
	case 53:
		return "dns"
	case 161, 162:
		return "snmp"
	case 389, 636:
		return "ldap"
	case 3306:
		return "mysql"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	case 1433:
		return "mssql"
	case 3389:
		return "rdp"
	case 5900:
		return "vnc"
	case 445:
		return "smb"
	case 1883:
		return "mqtt"
	case 5672:
		return "amqp"
	case 9042:
		return "cassandra"
	case 9200:
		return "elasticsearch"
	case 2375, 2376:
		return "docker"
	case 6443:
		return "k8s-api"
	case 11211:
		return "memcached"
	case 2181:
		return "zookeeper"
	case 554:
		return "rtsp"
	case 1935:
		return "rtmp"
	case 6881:
		return "bittorrent"
	default:
		return "unknown"
	}
}

// sortOpenPorts 对 OpenPort 切片按端口升序排列,返回新切片。
func sortOpenPorts(ports []OpenPort) []OpenPort {
	if len(ports) <= 1 {
		return ports
	}
	out := make([]OpenPort, len(ports))
	copy(out, ports)
	// 简单插入排序,端口列表通常不大,避免引入 sort.Slice 提高可读性。
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Port < out[j-1].Port; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// topPorts 是内置的 Top 常用端口列表,顺序参考 nmap top 1000 节选,
// 覆盖最常见的服务端口,用于 ScanTopPorts。
var topPorts = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
	135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515,
	543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028,
	1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000,
	3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432,
	5672, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8082, 8088,
	8443, 8888, 9100, 9999, 10000, 27017, 27018, 27019, 28017, 5601, 9200, 9300,
	11211, 15672, 6379, 7001, 7002, 8888, 9042, 9090, 9092, 1883, 8883, 2375, 2376,
	6443, 10250, 10255, 2181, 4000, 4001, 4040, 5984, 7474, 3000, 50070, 10050,
	10051, 2222, 4444, 6556, 49152, 49153, 49154, 49155, 49156, 49157,
}

// ParsePortSpec 解析端口范围字符串,如 "80,443,8080" 或 "1-1000" 或 "80,443,8000-8100"。
// 返回展开后的端口列表。非法格式返回错误。
func ParsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("portscanner: empty port spec")
	}
	parts := strings.Split(spec, ",")
	var ports []int
	seen := make(map[int]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			rangePorts, err := parsePortRange(p)
			if err != nil {
				return nil, err
			}
			for _, rp := range rangePorts {
				if !seen[rp] {
					seen[rp] = true
					ports = append(ports, rp)
				}
			}
		} else {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("portscanner: invalid port %q: %w", p, err)
			}
			if n < 1 || n > 65535 {
				return nil, fmt.Errorf("portscanner: port %d out of range", n)
			}
			if !seen[n] {
				seen[n] = true
				ports = append(ports, n)
			}
		}
	}
	return ports, nil
}

// parsePortRange 解析 "start-end" 形式的端口范围。
func parsePortRange(s string) ([]int, error) {
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("portscanner: invalid port range %q", s)
	}
	start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("portscanner: invalid range start %q: %w", parts[0], err)
	}
	end, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("portscanner: invalid range end %q: %w", parts[1], err)
	}
	if start < 1 || end < 1 || start > 65535 || end > 65535 {
		return nil, fmt.Errorf("portscanner: port range %d-%d out of range", start, end)
	}
	if start > end {
		start, end = end, start
	}
	if end-start > 65535 {
		return nil, fmt.Errorf("portscanner: range %d-%d too broad", start, end)
	}
	out := make([]int, 0, end-start+1)
	for p := start; p <= end; p++ {
		out = append(out, p)
	}
	return out, nil
}

// scanSYNFallback 是 SYN 扫描的降级实现: 调用 ScanTCP 全连接扫描。
// 当平台不支持 raw socket 或权限不足时由各平台文件回退到此方法。
func (s *PortScanner) scanSYNFallback(host string, ports []int) []OpenPort {
	if s.logger != nil {
		s.logger.Debug("scanner.portscanner",
			"SYN scan unsupported on this platform, fallback to TCP connect scan")
	}
	return s.ScanTCP(host, ports)
}
