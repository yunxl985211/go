// alive_probe.go 提供存活探测器 AliveProber,封装 ICMP/TCP/HTTP 三种
// 目标存活探测方式,用于主动扫描前的可达性确认。
//
// 跨平台说明:
//   - ProbeICMP 在 Linux 下使用 ip4:icmp raw socket(需 CAP_NET_RAW/root),
//     在 Windows/macOS 下无法直接发送 ICMP,降级为 TCP 80 端口探测。
//   - ProbeTCP / ProbeHTTP 在所有平台均可用,基于标准库 net 与 net/http。
//
// 所有探测方法均为只读、无副作用、对网络错误零 panic:
// 任何失败均返回 false 或 dead 状态,不向上抛出错误。
package scanner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/network"
)

// 默认探测超时时间,构造 AliveProber 时若未指定则使用本值。
const defaultProbeTimeout = 3 * time.Second

// AliveProber 是无影扫描器的目标存活探测器,封装 ICMP/TCP/HTTP 三种
// 探测方式,提供综合 ProbeAll 方法按 HTTP → TCP → ICMP 顺序尝试。
//
// AliveProber 自身不可变(除 logger 引用),可被并发安全调用。
type AliveProber struct {
	// dialer 共享的网络拨号器,用于 TCP 探测;为 nil 时使用 net.Dialer。
	dialer *network.Dialer
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// timeout 单次探测超时,<=0 时使用 defaultProbeTimeout。
	timeout time.Duration
	// httpClient 用于 HTTP 探测的客户端,由 dialer 派生或新建。
	httpClient *http.Client
}

// NewAliveProber 创建一个新的 AliveProber。
// dialer 可为 nil,此时 TCP/HTTP 探测回退到标准 net.Dialer。
// log 为 nil 时使用 logger.Default()。
// timeout<=0 时使用 defaultProbeTimeout。
func NewAliveProber(dialer *network.Dialer, log *logger.Hub, timeout time.Duration) *AliveProber {
	if log == nil {
		log = logger.Default()
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	p := &AliveProber{
		dialer: dialer,
		logger: log,
		timeout: timeout,
	}
	if dialer != nil {
		// 复用 dialer 的 HTTPClient 但缩短超时,以加速存活探测。
		base := dialer.HTTPClient()
		bc := *base
		bc.Timeout = timeout
		p.httpClient = &bc
	} else {
		p.httpClient = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
			},
		}
	}
	return p
}

// ProbeICMP 通过发送 ICMP Echo Request 判断主机是否存活。
//
// 行为受平台限制:
//   - Linux: 使用 ip4:icmp raw socket 发送 ICMP Echo,
//     需要 CAP_NET_RAW 或 root 权限;权限不足时返回 false。
//   - 非 Linux(Windows/macOS): raw socket 受限,降级为 TCP 80 探测。
//
// host 可为 IP 或域名(域名会先经系统 resolver 解析)。
// 任何网络错误均返回 false,不 panic。
func (p *AliveProber) ProbeICMP(host string) bool {
	return p.probeICMPPlatform(host)
}

// ProbeTCP 通过 TCP 全连接探测 host:port 是否可建立连接。
// 成功建立连接(无论服务是否发送 banner)即视为存活。
// host 可为 IP 或域名;任何错误返回 false。
func (p *AliveProber) ProbeTCP(host string, port int) bool {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	var conn net.Conn
	var err error
	if p.dialer != nil {
		conn, err = p.dialer.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		d.Timeout = p.timeout
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		if p.logger != nil {
			p.logger.Debug("scanner.alive_probe", fmt.Sprintf("ProbeTCP %s failed: %v", addr, err))
		}
		return false
	}
	_ = conn.Close()
	return true
}

// ProbeHTTP 通过发送 HEAD(回退 GET)请求判断 HTTP 端点是否存活。
// 任何 HTTP 响应(无论状态码)均视为存活;仅网络错误或超时返回 false。
// urlStr 必须是完整 URL(含 scheme),否则返回 false。
func (p *AliveProber) ProbeHTTP(urlStr string) bool {
	if urlStr == "" {
		return false
	}
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, urlStr, nil)
	if err != nil {
		if p.logger != nil {
			p.logger.Debug("scanner.alive_probe", fmt.Sprintf("ProbeHTTP new request %s failed: %v", urlStr, err))
		}
		return false
	}
	req.Header.Set("User-Agent", "Shadowless-Scanner/1.0")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		// 部分服务器不支持 HEAD,回退到 GET。
		req.Method = http.MethodGet
		resp, err = p.httpClient.Do(req)
		if err != nil {
			if p.logger != nil {
				p.logger.Debug("scanner.alive_probe", fmt.Sprintf("ProbeHTTP %s failed: %v", urlStr, err))
			}
			return false
		}
	}
	_ = resp.Body.Close()
	return true
}

// ProbeAll 综合探测目标存活状态,按 HTTP → TCP → ICMP 顺序尝试,
// 任一探测成功即返回 TargetAlive;全部失败返回 TargetDead。
//
// target 可为 URL(http://host:port/path)或 host[:port] 形式。
// 若 target 是 URL,优先 HTTP 探测;若可解析出端口,失败后再 TCP 探测该端口;
// 最后 ICMP 探测主机。
func (p *AliveProber) ProbeAll(target string) TargetStatus {
	host, port, urlStr := parseProbeTarget(target)
	if urlStr != "" {
		if p.ProbeHTTP(urlStr) {
			return TargetAlive
		}
	}
	if host != "" && port > 0 {
		if p.ProbeTCP(host, port) {
			return TargetAlive
		}
	} else if host != "" {
		// 未指定端口时探测常用端口。
		for _, sp := range []int{80, 443, 22} {
			if p.ProbeTCP(host, sp) {
				return TargetAlive
			}
		}
	}
	if host != "" {
		if p.ProbeICMP(host) {
			return TargetAlive
		}
	}
	return TargetDead
}

// parseProbeTarget 解析 target 字符串,返回 host、port 与完整 URL。
// 三者中可能为空(如纯 IP 输入时 urlStr 为空)。
// 形如:
//   - "http://host:port/path" -> host, port, url
//   - "host:port" -> host, port, ""
//   - "host" 或 IP -> host, 0, ""
//
// 对于 http(s):// URL,若未显式指定端口,会按 scheme 推断默认端口
// (http=80, https=443)。
func parseProbeTarget(target string) (host string, port int, urlStr string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, ""
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		urlStr = target
		scheme := "http"
		if strings.HasPrefix(target, "https://") {
			scheme = "https"
		}
		// 简化解析: 取 // 后到第一个 / 之前的部分作为 host[:port]。
		rest := target
		if idx := strings.Index(rest, "://"); idx >= 0 {
			rest = rest[idx+3:]
		}
		if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
			rest = rest[:idx]
		}
		host, port = splitHostPortDefault(rest)
		// 未显式指定端口时按 scheme 推断。
		if port == 0 {
			if scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		return host, port, urlStr
	}
	host, port = splitHostPortDefault(target)
	return host, port, ""
}

// splitHostPortDefault 拆分 host:port,失败时仅返回 host 与 0 端口。
// 支持 IPv4 与域名;IPv6 不在本简化实现范围内。
func splitHostPortDefault(s string) (string, int) {
	// 排除 IPv6 形式(包含多个冒号)。
	if strings.Count(s, ":") > 1 {
		return s, 0
	}
	idx := strings.LastIndex(s, ":")
	if idx <= 0 || idx >= len(s)-1 {
		return s, 0
	}
	portStr := s[idx+1:]
	port := 0
	for _, c := range portStr {
		if c < '0' || c > '9' {
			return s, 0
		}
		port = port*10 + int(c-'0')
	}
	if port <= 0 || port > 65535 {
		return s, 0
	}
	return s[:idx], port
}
