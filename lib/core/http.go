package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

// HTTPEngine 是核心 HTTP 协议引擎，基于原生 net 包扩展实现。
// 支持自定义 HTTP 请求构造、连接池管理、超时控制、指纹识别，
// 集成协议指纹配置，支持 HTTP/1.1、HTTP/2 协议。
type HTTPEngine struct {
	// 配置
	defaultTimeout time.Duration
	maxIdleConns   int
	maxConnsPerHost int
	// 连接池
	dialer *net.Dialer
	tlsConfig *tls.Config
	h1Transport map[string]*reusableConn // 复用连接池（按 host:port 索引）
	h2Transport *http2.Transport
	poolMu sync.Mutex
	// 指纹库
	fingerprints *FingerprintStore
	// 统计
	stats *HTTPStats
	// UA 池
	userAgents []string
	uaCounter atomic.Uint64
}

// HTTPStats HTTP 引擎统计
type HTTPStats struct {
	TotalRequests  atomic.Int64
	SuccessCount   atomic.Int64
	FailedCount    atomic.Int64
	TotalLatencyNs atomic.Int64
}

// AvgLatency 返回平均延迟
func (s *HTTPStats) AvgLatency() time.Duration {
	n := s.TotalRequests.Load()
	if n == 0 {
		return 0
	}
	return time.Duration(s.TotalLatencyNs.Load() / n)
}

// HTTPEngineConfig HTTP 引擎配置
type HTTPEngineConfig struct {
	DefaultTimeout  time.Duration
	MaxIdleConns    int
	MaxConnsPerHost int
	UserAgents      []string
	TLSInsecure     bool // 是否跳过 TLS 证书校验
}

// NewHTTPEngine 创建 HTTP 引擎
func NewHTTPEngine(cfg HTTPEngineConfig, fps *FingerprintStore) *HTTPEngine {
	if cfg.DefaultTimeout == 0 {
		cfg.DefaultTimeout = 10 * time.Second
	}
	if cfg.MaxIdleConns == 0 {
		cfg.MaxIdleConns = 200
	}
	if cfg.MaxConnsPerHost == 0 {
		cfg.MaxConnsPerHost = 20
	}
	if len(cfg.UserAgents) == 0 {
		cfg.UserAgents = []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		}
	}
	e := &HTTPEngine{
		defaultTimeout:  cfg.DefaultTimeout,
		maxIdleConns:    cfg.MaxIdleConns,
		maxConnsPerHost: cfg.MaxConnsPerHost,
		dialer: &net.Dialer{
			Timeout:   cfg.DefaultTimeout,
			KeepAlive: 30 * time.Second,
		},
		tlsConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSInsecure,
			MinVersion:         tls.VersionTLS10,
		},
		h1Transport:  make(map[string]*reusableConn),
		h2Transport:  &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.TLSInsecure}},
		fingerprints: fps,
		userAgents:   cfg.UserAgents,
		stats:        &HTTPStats{},
	}
	return e
}

// Request 表示一个 HTTP 请求构造体，支持自定义请求头、请求体、传输编码
type Request struct {
	Method      string
	URL         string
	Host        string
	Headers     map[string]string
	Body        []byte
	Params      map[string]string // URL query 参数
	Form        map[string]string // application/x-www-form-urlencoded 表单
	JSON        []byte            // application/json body（如设置则覆盖 Body）
	Timeout     time.Duration
	FollowRedirects int
	// 高级控制
	UseHTTP2       *bool // 强制使用 HTTP/2 或 HTTP/1.1，nil 表示自动协商
	RawPath        string // 原始路径（用于 WAF 绕过场景下的路径混淆）
	TransferEncoding string // chunked / identity
	Proxy          string // 单次请求代理
	// 上下文
	ctx context.Context
}

// NewRequest 创建 GET 请求
func NewRequest(rawURL string) *Request {
	return &Request{
		Method:  "GET",
		URL:     rawURL,
		Headers: make(map[string]string),
	}
}

// NewPOSTRequest 创建 POST 请求
func NewPOSTRequest(rawURL string, body []byte) *Request {
	return &Request{
		Method:  "POST",
		URL:     rawURL,
		Headers: make(map[string]string),
		Body:    body,
	}
}

// WithContext 绑定上下文
func (r *Request) WithContext(ctx context.Context) *Request {
	r.ctx = ctx
	return r
}

// SetHeader 设置请求头
func (r *Request) SetHeader(key, value string) *Request {
	if r.Headers == nil {
		r.Headers = make(map[string]string)
	}
	r.Headers[key] = value
	return r
}

// SetUA 设置 User-Agent
func (r *Request) SetUA(ua string) *Request {
	return r.SetHeader("User-Agent", ua)
}

// SetJSON 设置 JSON body 并自动添加 Content-Type
func (r *Request) SetJSON(body []byte) *Request {
	r.JSON = body
	r.SetHeader("Content-Type", "application/json")
	return r
}

// SetForm 设置表单 body 并自动添加 Content-Type
func (r *Request) SetForm(form map[string]string) *Request {
	r.Form = form
	r.SetHeader("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// SetCookie 设置 Cookie
func (r *Request) SetCookie(cookie string) *Request {
	return r.SetHeader("Cookie", cookie)
}

// SetBasicAuth 设置 Basic 认证
func (r *Request) SetBasicAuth(user, pass string) *Request {
	cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return r.SetHeader("Authorization", "Basic "+cred)
}

// Response 表示一个 HTTP 卻应
type Response struct {
	StatusCode    int
	Reason        string
	Proto         string
	Headers       map[string][]string
	Body          []byte
	BodyText      string
	ContentLength int64
	Duration      time.Duration
	RemoteAddr    string
	TLS           *tls.ConnectionState
	// 指纹识别结果
	Fingerprint *FingerprintMatch
	// 原始请求（用于证据保留）
	RawRequest  string
	RawResponse string
}

// Header 获取首个响应头值
func (r *Response) Header(key string) string {
	if vals, ok := r.Headers[normalizeHeaderKey(key)]; ok && len(vals) > 0 {
		return vals[0]
	}
	return ""
}

// HeaderContains 响应头是否包含子串（不区分大小写）
func (r *Response) HeaderContains(key, sub string) bool {
	for k, vals := range r.Headers {
		if strings.EqualFold(k, key) {
			for _, v := range vals {
				if strings.Contains(strings.ToLower(v), strings.ToLower(sub)) {
					return true
				}
			}
		}
	}
	return false
}

// BodyContains 响应体是否包含子串（不区分大小写）
func (r *Response) BodyContains(sub string) bool {
	return strings.Contains(strings.ToLower(r.BodyText), strings.ToLower(sub))
}

// normalizeHeaderKey 规范化响应头键名（首字母大写）
func normalizeHeaderKey(k string) string {
	// net/http 已规范化为 Title-Case，这里直接原样
	return k
}

// Do 执行 HTTP 请求
func (e *HTTPEngine) Do(req *Request) (*Response, error) {
	start := time.Now()
	if req.ctx == nil {
		req.ctx = context.Background()
	}
	if req.Timeout == 0 {
		req.Timeout = e.defaultTimeout
	}
	if _, ok := req.Headers["User-Agent"]; !ok {
		req.SetUA(e.randomUA())
	}

	resp, err := e.doInternal(req)
	elapsed := time.Since(start)
	e.stats.TotalRequests.Add(1)
	if err != nil {
		e.stats.FailedCount.Add(1)
		return nil, err
	}
	resp.Duration = elapsed
	e.stats.SuccessCount.Add(1)
	e.stats.TotalLatencyNs.Add(int64(elapsed))

	// 自动指纹识别
	if e.fingerprints != nil && resp != nil {
		resp.Fingerprint = e.fingerprints.Match(resp)
	}
	return resp, nil
}

// doInternal 内部请求执行逻辑，根据协议走不同路径
func (e *HTTPEngine) doInternal(req *Request) (*Response, error) {
	parsed, err := url.Parse(req.URL)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme: %s", parsed.Scheme)
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if req.Host == "" {
		req.Host = parsed.Host
	}

	// 构造最终路径
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	if req.RawPath != "" {
		path = req.RawPath
	}
	// 合并 query
	query := parsed.Query()
	for k, v := range req.Params {
		query.Set(k, v)
	}
	if len(query) > 0 {
		path = path + "?" + query.Encode()
	}

	// 构造 body
	body, contentType, err := e.buildBody(req)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		if _, ok := req.Headers["Content-Type"]; !ok {
			req.Headers["Content-Type"] = contentType
		}
	}

	// 构造请求行与头
	reqLines := e.buildRequestLines(req, path, parsed.Host, body)

	// 选择协议
	useHTTP2 := false
	if req.UseHTTP2 != nil {
		useHTTP2 = *req.UseHTTP2
	} else if parsed.Scheme == "https" {
		// 自动协商：HTTPS 且支持 ALPN h2 时使用 HTTP/2
		useHTTP2 = e.shouldUseHTTP2(req.ctx, host, port)
	}

	if useHTTP2 && parsed.Scheme == "https" {
		return e.doHTTP2(req, reqLines, body, parsed)
	}
	return e.doHTTP1(req, reqLines, body, parsed, host, port)
}

// buildBody 构造请求体
func (e *HTTPEngine) buildBody(req *Request) ([]byte, string, error) {
	if req.JSON != nil {
		return req.JSON, "application/json", nil
	}
	if req.Form != nil {
		form := url.Values{}
		for k, v := range req.Form {
			form.Set(k, v)
		}
		return []byte(form.Encode()), "application/x-www-form-urlencoded", nil
	}
	return req.Body, "", nil
}

// buildRequestLines 构造请求行与请求头文本（用于 HTTP/1.1 原始发送）
func (e *HTTPEngine) buildRequestLines(req *Request, path, host string, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	// 默认头
	if _, ok := req.Headers["Accept"]; !ok {
		b.WriteString("Accept: */*\r\n")
	}
	if _, ok := req.Headers["Connection"]; !ok {
		b.WriteString("Connection: keep-alive\r\n")
	}
	if _, ok := req.Headers["Accept-Encoding"]; !ok {
		b.WriteString("Accept-Encoding: gzip, deflate\r\n")
	}
	if len(body) > 0 {
		if _, ok := req.Headers["Content-Length"]; !ok {
			fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
		}
	}
	if req.TransferEncoding != "" {
		fmt.Fprintf(&b, "Transfer-Encoding: %s\r\n", req.TransferEncoding)
	}
	// 用户自定义头
	for k, v := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n")
	return b.String()
}

// doHTTP1 通过原生 net 包发送 HTTP/1.1 请求，支持连接复用
func (e *HTTPEngine) doHTTP1(req *Request, reqLines string, body []byte, parsed *url.URL, host, port string) (*Response, error) {
	addr := net.JoinHostPort(host, port)
	conn, err := e.acquireConn(req.ctx, addr, parsed.Scheme == "https", req)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	// 设置写超时
	deadline := time.Now().Add(req.Timeout)
	if dl, ok := req.ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// 写入请求
	rawReq := reqLines + string(body)
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		e.releaseConn(addr, conn, true)
		return nil, fmt.Errorf("write request: %w", err)
	}

	// 读取响应
	resp, err := readHTTPResponse(bufio.NewReader(conn))
	if err != nil {
		e.releaseConn(addr, conn, true)
		return nil, fmt.Errorf("read response: %w", err)
	}
	resp.RawRequest = rawReq

	// 判断连接是否可复用
	shouldClose := strings.EqualFold(resp.Header("Connection"), "close")
	e.releaseConn(addr, conn, shouldClose)
	return resp, nil
}

// doHTTP2 通过 http2.Transport 发送 HTTP/2 请求
func (e *HTTPEngine) doHTTP2(req *Request, reqLines string, body []byte, parsed *url.URL) (*Response, error) {
	// http2.Transport 内部维护连接池
	ctx, cancel := context.WithTimeout(req.ctx, req.Timeout)
	defer cancel()

	method := req.Method
	if method == "" {
		method = "GET"
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}

	h2Req, err := http.NewRequestWithContext(ctx, method, parsed.Scheme+"://"+parsed.Host+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range req.Headers {
		h2Req.Header.Set(k, v)
	}
	h2Resp, err := e.h2Transport.RoundTrip(h2Req)
	if err != nil {
		return nil, err
	}
	defer h2Resp.Body.Close()

	resp := &Response{
		StatusCode: h2Resp.StatusCode,
		Reason:     h2Resp.Status,
		Proto:      h2Resp.Proto,
		Headers:    make(map[string][]string),
	}
	for k, vals := range h2Resp.Header {
		resp.Headers[k] = vals
	}
	respBody, err := io.ReadAll(h2Resp.Body)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	resp.Body = respBody
	resp.BodyText = string(respBody)
	resp.ContentLength = int64(len(respBody))
	return resp, nil
}

// shouldUseHTTP2 探测目标是否支持 HTTP/2
func (e *HTTPEngine) shouldUseHTTP2(ctx context.Context, host, port string) bool {
	addr := net.JoinHostPort(host, port)
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		return false
	}
	defer conn.Close()
	state := conn.ConnectionState()
	for _, p := range state.NegotiatedProtocol {
		_ = p
	}
	return state.NegotiatedProtocol == "h2"
}

// acquireConn 获取连接（复用或新建）
func (e *HTTPEngine) acquireConn(ctx context.Context, addr string, useTLS bool, req *Request) (net.Conn, error) {
	// 代理支持
	if req.Proxy != "" {
		return e.dialViaProxy(ctx, addr, req.Proxy, useTLS, req)
	}
	// 先从池中取
	if c := e.takeFromPool(addr); c != nil && c.isAlive() {
		return c.conn, nil
	}
	// 新建连接
	if useTLS {
		tlsConn, err := tls.DialWithDialer(e.dialer, "tcp", addr, e.tlsConfig)
		if err != nil {
			return nil, err
		}
		return tlsConn, nil
	}
	return e.dialer.DialContext(ctx, "tcp", addr)
}

// dialViaProxy 通过代理建立连接
func (e *HTTPEngine) dialViaProxy(ctx context.Context, targetAddr, proxyURL string, useTLS bool, req *Request) (net.Conn, error) {
	pu, err := url.Parse(proxyURL)
	if err != nil {
		return nil, err
	}
	switch pu.Scheme {
	case "http", "https":
		return e.dialViaHTTPProxy(ctx, targetAddr, pu, useTLS)
	case "socks5", "socks5h":
		return e.dialViaSocks5(ctx, targetAddr, pu, useTLS)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", pu.Scheme)
	}
}

// dialViaHTTPProxy 通过 HTTP CONNECT 隧道建立连接
func (e *HTTPEngine) dialViaHTTPProxy(ctx context.Context, targetAddr string, pu *url.URL, useTLS bool) (net.Conn, error) {
	proxyAddr := pu.Host
	if proxyAddr == "" {
		proxyAddr = pu.Path
	}
	conn, err := e.dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	// 发送 CONNECT
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if pu.User != nil {
		cred := base64.StdEncoding.EncodeToString([]byte(pu.User.String()))
		connectReq += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	connectReq += "\r\n"
	if _, err := conn.Write([]byte(connectReq)); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := readHTTPResponse(bufio.NewReader(conn))
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %d %s", resp.StatusCode, resp.Reason)
	}
	if useTLS {
		tlsConn := tls.Client(conn, e.tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			tlsConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return conn, nil
}

// dialViaSocks5 通过 SOCKS5 代理建立连接（最简实现，依赖 net 包扩展）
func (e *HTTPEngine) dialViaSocks5(ctx context.Context, targetAddr string, pu *url.URL, useTLS bool) (net.Conn, error) {
	// 简化实现：先直接走标准库后续接入 golang.org/x/net/proxy
	return nil, fmt.Errorf("socks5 proxy not yet supported, target %s", targetAddr)
}

// takeFromPool 从连接池获取一条复用连接
func (e *HTTPEngine) takeFromPool(addr string) *reusableConn {
	e.poolMu.Lock()
	defer e.poolMu.Unlock()
	c, ok := e.h1Transport[addr]
	if !ok {
		return nil
	}
	delete(e.h1Transport, addr)
	return c
}

// releaseConn 释放连接回池（如不可复用则关闭）
func (e *HTTPEngine) releaseConn(addr string, conn net.Conn, close bool) {
	if close {
		conn.Close()
		return
	}
	e.poolMu.Lock()
	defer e.poolMu.Unlock()
	if len(e.h1Transport) >= e.maxIdleConns {
		conn.Close()
		return
	}
	e.h1Transport[addr] = &reusableConn{conn: conn, lastUsed: time.Now()}
}

// Close 清理所有连接
func (e *HTTPEngine) Close() error {
	e.poolMu.Lock()
	defer e.poolMu.Unlock()
	for _, c := range e.h1Transport {
		c.conn.Close()
	}
	e.h1Transport = make(map[string]*reusableConn)
	return nil
}

// Stats 返回统计
func (e *HTTPEngine) Stats() *HTTPStats {
	return e.stats
}

// randomUA 随机返回一个 UA
func (e *HTTPEngine) randomUA() string {
	if len(e.userAgents) == 0 {
		return "Gosm/1.0"
	}
	n := e.uaCounter.Add(1)
	return e.userAgents[int(n-1)%len(e.userAgents)]
}

// reusableConn 可复用的连接包装
type reusableConn struct {
	conn     net.Conn
	lastUsed time.Time
}

// isAlive 判断连接是否仍可用
func (rc *reusableConn) isAlive() bool {
	if rc == nil || rc.conn == nil {
		return false
	}
	// 简单通过 SetReadDeadline 立即返回探测
	_ = rc.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	one := make([]byte, 1)
	_, err := rc.conn.Read(one)
	_ = rc.conn.SetReadDeadline(time.Time{})
	if err != nil {
		// 读超时或 EOF 都视为可用（如果是 read timeout）
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return true
		}
		return false
	}
	return true
}

// readHTTPResponse 读取并解析 HTTP/1.1 响应
func readHTTPResponse(br *bufio.Reader) (*Response, error) {
	resp := &Response{Headers: make(map[string][]string)}
	// 状态行
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed status line: %s", line)
	}
	resp.Proto = parts[0]
	if _, err := fmt.Sscanf(parts[1], "%d", &resp.StatusCode); err != nil {
		return nil, fmt.Errorf("invalid status code: %s", parts[1])
	}
	if len(parts) >= 3 {
		resp.Reason = parts[2]
	}
	// 头部
	for {
		line, err = br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		resp.Headers[key] = append(resp.Headers[key], val)
	}
	// Transfer-Encoding: chunked
	te := strings.ToLower(resp.Header("Transfer-Encoding"))
	var body []byte
	if te == "chunked" {
		body, err = readChunkedBody(br)
	} else {
		// Content-Length
		cl := resp.Header("Content-Length")
		if cl != "" {
			var length int
			if _, err := fmt.Sscanf(cl, "%d", &length); err == nil {
				body = make([]byte, length)
				_, err = io.ReadFull(br, body)
			}
		} else {
			// 无 Content-Length，读到连接关闭
			body, err = io.ReadAll(br)
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	// 解压
	body, err = decompressBody(resp.Header("Content-Encoding"), body)
	if err != nil {
		return nil, err
	}
	resp.Body = body
	resp.BodyText = string(body)
	resp.ContentLength = int64(len(body))
	return resp, nil
}

// readChunkedBody 读取 chunked 编码的响应体
func readChunkedBody(br *bufio.Reader) ([]byte, error) {
	var body []byte
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		// chunk size 后可能有 ;ext
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = line[:idx]
		}
		var size int
		if _, err := fmt.Sscanf(line, "%x", &size); err != nil {
			return nil, fmt.Errorf("invalid chunk size: %s", line)
		}
		if size == 0 {
			// 读尾部 CRLF
			_, _ = br.ReadString('\n')
			break
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		body = append(body, chunk...)
		// 读尾部 CRLF
		_, _ = br.ReadString('\n')
	}
	return body, nil
}

// decompressBody 解压响应体（当前仅支持 identity，gzip/deflate 在标准库之外由 utils 处理）
func decompressBody(encoding string, body []byte) ([]byte, error) {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	if encoding == "" || encoding == "identity" {
		return body, nil
	}
	// gzip/deflate 解压在 utils 包中提供 helper，这里避免循环依赖，
	// HTTP 引擎保持纯协议层，由上层调用 utils.GunzipIfNeeded
	return body, nil
}

// FingerprintMatch 指纹识别匹配结果
type FingerprintMatch struct {
	Product    string // 识别出的产品名
	Version    string // 版本
	Category   string // 类别：webserver/framework/cms/middleware
	OS         string // 操作系统推断
	Lang       string // 编程语言
	Confidence int    // 置信度 0-100
	Source     string // 命中来源：header/body/banner
	Matched    string // 命中的具体规则
}

// FingerprintRule 单条指纹规则
type FingerprintRule struct {
	Name      string            `json:"name"`
	Category  string            `json:"category"`
	Product   string            `json:"product"`
	Version   string            `json:"version,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      []string          `json:"body,omitempty"`
	Banner    []string          `json:"banner,omitempty"`
	Confidence int              `json:"confidence"`
}

// FingerprintStore 指纹库，支持快速匹配
type FingerprintStore struct {
	rules []FingerprintRule
	// 索引：按响应头键建立索引，加速匹配
	byHeader map[string][]*FingerprintRule
}

// NewFingerprintStore 创建指纹库
func NewFingerprintStore(rules []FingerprintRule) *FingerprintStore {
	s := &FingerprintStore{
		rules:    rules,
		byHeader: make(map[string][]*FingerprintRule),
	}
	for i := range rules {
		r := &rules[i]
		for k := range r.Headers {
			s.byHeader[strings.ToLower(k)] = append(s.byHeader[strings.ToLower(k)], r)
		}
	}
	return s
}

// AddRule 动态添加规则
func (s *FingerprintStore) AddRule(r FingerprintRule) {
	s.rules = append(s.rules, r)
	idx := len(s.rules) - 1
	for k := range r.Headers {
		s.byHeader[strings.ToLower(k)] = append(s.byHeader[strings.ToLower(k)], &s.rules[idx])
	}
}

// Match 在响应上执行指纹匹配
func (s *FingerprintStore) Match(resp *Response) *FingerprintMatch {
	if s == nil || resp == nil {
		return nil
	}
	best := &FingerprintMatch{Confidence: 0}
	// 基于响应头匹配
	for k, vals := range resp.Headers {
		k = strings.ToLower(k)
		rules := s.byHeader[k]
		for _, r := range rules {
			pattern, ok := r.Headers[respHeaderOrig(k, resp)]
			if !ok {
				// 规则的 key 在 JSON 中已是首字母大写形式，做大小写不敏感匹配
				for rk, rv := range r.Headers {
					if strings.EqualFold(rk, k) {
						pattern = rv
						ok = true
						break
					}
				}
			}
			if !ok {
				continue
			}
			val := strings.Join(vals, ", ")
			if matchPattern(val, pattern) {
				if r.Confidence > best.Confidence {
					best = &FingerprintMatch{
						Product:    r.Product,
						Version:    r.Version,
						Category:   r.Category,
						Confidence: r.Confidence,
						Source:     "header",
						Matched:    fmt.Sprintf("%s: %s", k, val),
					}
				}
			}
		}
	}
	// 基于 body 匹配
	bodyLower := strings.ToLower(resp.BodyText)
	for _, r := range s.rules {
		for _, kw := range r.Body {
			if strings.Contains(bodyLower, strings.ToLower(kw)) {
				if r.Confidence > best.Confidence {
					best = &FingerprintMatch{
						Product:    r.Product,
						Version:    r.Version,
						Category:   r.Category,
						Confidence: r.Confidence,
						Source:     "body",
						Matched:    kw,
					}
				}
			}
		}
	}
	if best.Confidence == 0 {
		return nil
	}
	// 从 Server 头提取版本
	if v := extractVersion(resp.Header("Server")); v != "" && best.Version == "" {
		best.Version = v
	}
	return best
}

// respHeaderOrig 取响应头原始 key（用于回查规则中的 key）
func respHeaderOrig(_ string, _ *Response) string {
	return ""
}

// matchPattern 模式匹配，支持简单通配符 *
func matchPattern(text, pattern string) bool {
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	// 简化：包含匹配
	return strings.Contains(strings.ToLower(text), strings.ToLower(pattern))
}

// extractVersion 从 Server 头等字符串中提取版本号
func extractVersion(s string) string {
	// 形如 nginx/1.23.4
	idx := strings.Index(s, "/")
	if idx < 0 {
		return ""
	}
	rest := s[idx+1:]
	// 截取到第一个空白
	for i, c := range rest {
		if c == ' ' || c == '(' || c == ',' {
			return rest[:i]
		}
	}
	return rest
}

// DefaultFingerprints 内置默认指纹规则集
// 实际内置 200+ 指纹由 data/http.json 加载，这里给出常用的核心子集作为兜底
func DefaultFingerprints() []FingerprintRule {
	return []FingerprintRule{
		{Name: "nginx", Category: "webserver", Product: "nginx", Headers: map[string]string{"Server": "nginx"}, Confidence: 80},
		{Name: "apache", Category: "webserver", Product: "apache", Headers: map[string]string{"Server": "apache"}, Confidence: 80},
		{Name: "iis", Category: "webserver", Product: "microsoft-iis", Headers: map[string]string{"Server": "microsoft-iis"}, Confidence: 85},
		{Name: "tomcat", Category: "middleware", Product: "tomcat", Headers: map[string]string{"Server": "coyote"}, Confidence: 75},
		{Name: "jetty", Category: "middleware", Product: "jetty", Headers: map[string]string{"Server": "jetty"}, Confidence: 75},
		{Name: "express", Category: "framework", Product: "express", Headers: map[string]string{"X-Powered-By": "express"}, Confidence: 70},
		{Name: "php", Category: "lang", Product: "php", Headers: map[string]string{"X-Powered-By": "php"}, Confidence: 70},
		{Name: "aspnet", Category: "framework", Product: "asp.net", Headers: map[string]string{"X-Powered-By": "asp.net"}, Confidence: 70},
		{Name: "x-aspnet-version", Category: "framework", Product: "asp.net", Headers: map[string]string{"X-AspNet-Version": "*"}, Confidence: 75},
		{Name: "wordpress", Category: "cms", Product: "wordpress", Body: []string{"wp-content", "wp-includes"}, Confidence: 80},
		{Name: "joomla", Category: "cms", Product: "joomla", Body: []string{"/components/com_", "joomla!"}, Confidence: 80},
		{Name: "drupal", Category: "cms", Product: "drupal", Body: []string{"drupal.js", "sites/all/themes"}, Confidence: 80},
		{Name: "discuz", Category: "cms", Product: "discuz", Body: []string{"discuz_uid", "content='discuz"}, Confidence: 80},
		{Name: "dedecms", Category: "cms", Product: "dedecms", Body: []string{"dedeajax", "/templets/"}, Confidence: 75},
		{Name: "springboot", Category: "framework", Product: "spring-boot", Body: []string{"whitelabel error page"}, Confidence: 85},
		{Name: "shiro", Category: "framework", Product: "apache-shiro", Headers: map[string]string{"Set-Cookie": "rememberme=deleteme"}, Confidence: 85},
		{Name: "struts", Category: "framework", Product: "struts", Headers: map[string]string{"X-Powered-By": "struts"}, Confidence: 75},
		{Name: "thinkphp", Category: "framework", Product: "thinkphp", Headers: map[string]string{"X-Powered-By": "thinkphp"}, Confidence: 75},
	}
}
