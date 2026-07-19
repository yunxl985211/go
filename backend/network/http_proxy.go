package network

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"shadowless/backend/logger"
)

// HTTPProxyDialer 通过 HTTP CONNECT 代理建立 TCP 隧道连接。
//
// 实现 RFC 7231 的 CONNECT 方法:客户端向代理发送
//
//	CONNECT host:port HTTP/1.1
//	Host: host:port
//	[Proxy-Authorization: Basic ...]
//
// 代理返回 200 后,该 TCP 连接即作为到目标的透明隧道使用。
// 仅支持 HTTP/HTTPS 代理,不支持 SOCKS。
//
// HTTPProxyDialer 不可变,可被并发安全调用。
type HTTPProxyDialer struct {
	// proxyURL 是代理地址(*url.URL),Scheme 通常为 http/https。
	proxyURL *url.URL
	// auth 是可选的 Basic 认证凭据。
	auth HTTPProxyAuth
	// timeout 拨号与握手超时时间,<=0 时默认 30 秒。
	timeout time.Duration
	// log 用于输出调试/错误日志,为 nil 时使用 logger.Default()。
	log *logger.Hub
}

// HTTPProxyAuth 描述 HTTP 代理 Basic 认证凭据。
type HTTPProxyAuth struct {
	// Username 用户名。
	Username string
	// Password 密码。
	Password string
}

// NewHTTPProxyDialer 创建一个新的 HTTP 代理拨号器。
// proxyURL 形如 "http://user:pass@127.0.0.1:8080";
// 若 URL 中包含 user:pass 信息,会自动填充 auth;
// 显式传入的 auth 优先级高于 URL 内嵌凭据;
// timeout <=0 时默认 30 秒;log 为 nil 时使用 logger.Default()。
func NewHTTPProxyDialer(proxyURL string, auth HTTPProxyAuth, timeout time.Duration, log *logger.Hub) (*HTTPProxyDialer, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("http_proxy: parse proxy url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("http_proxy: unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("http_proxy: missing proxy host")
	}
	// URL 内嵌的凭据作为 fallback。
	effectiveAuth := auth
	if effectiveAuth.Username == "" && effectiveAuth.Password == "" {
		if u.User != nil {
			effectiveAuth.Username = u.User.Username()
			effectiveAuth.Password, _ = u.User.Password()
		}
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if log == nil {
		log = logger.Default()
	}
	return &HTTPProxyDialer{
		proxyURL: u,
		auth:     effectiveAuth,
		timeout:  timeout,
		log:      log,
	}, nil
}

// Dial 经 HTTP CONNECT 代理建立到 addr(host:port) 的 TCP 连接。
// network 仅支持 "tcp" / "tcp4" / "tcp6",其他返回错误。
// 握手包含:TCP 连接到代理 → 发送 CONNECT 请求 → 读取并校验响应。
func (d *HTTPProxyDialer) Dial(network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("http_proxy: unsupported network %q", network)
	}
	proxyHost := d.proxyURL.Host
	conn, err := net.DialTimeout("tcp", proxyHost, d.timeout)
	if err != nil {
		return nil, fmt.Errorf("http_proxy: dial proxy %s: %w", proxyHost, err)
	}
	if d.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(d.timeout))
	}
	wrapped, err := d.connect(conn, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = wrapped.SetDeadline(time.Time{})
	return wrapped, nil
}

// connect 发送 CONNECT 请求并校验响应,返回包装后的连接(可能含缓冲字节)。
// 使用 bufio.Reader 解析响应头,并通过 bufferedConn 保留可能已缓冲的
// 隧道后续字节,避免数据丢失。
func (d *HTTPProxyDialer) connect(conn net.Conn, addr string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("http_proxy: invalid addr %q: %w", addr, err)
	}
	req := buildConnectRequest(addr, d.auth)
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("http_proxy: write CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("http_proxy: read status line: %w", err)
	}
	statusLine = strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("http_proxy: malformed status line %q", statusLine)
	}
	if parts[0] != "HTTP/1.0" && parts[0] != "HTTP/1.1" {
		return nil, fmt.Errorf("http_proxy: unexpected proto %q", parts[0])
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("http_proxy: invalid status code %q", parts[1])
	}
	if code != 200 {
		return nil, fmt.Errorf("http_proxy: CONNECT failed: %s", statusLine)
	}
	// 读取剩余头部直到空行(丢弃)。
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("http_proxy: read headers: %w", err)
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	// 使用 bufferedConn 包装,使后续 Read 优先消费 br 已缓冲字节。
	return &bufferedConn{r: br, Conn: conn}, nil
}

// buildConnectRequest 构造 HTTP CONNECT 请求字节序列。
func buildConnectRequest(addr string, auth HTTPProxyAuth) []byte {
	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(addr)
	b.WriteString(" HTTP/1.1\r\n")
	b.WriteString("Host: ")
	b.WriteString(addr)
	b.WriteString("\r\n")
	if auth.Username != "" || auth.Password != "" {
		cred := auth.Username + ":" + auth.Password
		enc := base64.StdEncoding.EncodeToString([]byte(cred))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(enc)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// bufferedConn 包装 net.Conn 与 bufio.Reader,确保 bufio 中已缓冲
// 但尚未消费的字节在后续 Read 中优先返回,避免隧道数据丢失。
type bufferedConn struct {
	r *bufio.Reader
	net.Conn
}

// Read 优先从 bufio.Reader 读取,利用其内部缓冲。
func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
