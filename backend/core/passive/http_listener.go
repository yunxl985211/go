// http_listener.go 实现无影扫描器的 HTTP 正向代理监听器,
// 在本地端口监听 HTTP 流量并作为正向代理将请求转发到目标服务器,
// 同时捕获请求/响应封装为 types.HTTPTransaction 推送到 trafficChan。
//
// 支持两种工作模式:
//   - 普通 HTTP 请求: 解析后转发到目标,捕获请求/响应
//   - CONNECT 隧道(HTTPS): 建立 TCP 隧道双向转发,不解密 TLS,仅记录元数据
//
// 可选上游代理(upstreamURL)将无影作为链式代理下游,所有出站流量经上游代理转发。
package passive

import (
	"bufio"
	"bytes"
	"context"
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

	"github.com/google/uuid"

	"shadowless/backend/logger"
	"shadowless/backend/types"
	"shadowless/backend/utils"
)

// maxPassiveBodyBytes 限制单次捕获的请求/响应 body 大小,防止内存爆炸。
const maxPassiveBodyBytes = 4 * 1024 * 1024

// tunnelBufferSize 是 CONNECT 隧道双向转发内部使用的缓冲大小。
const tunnelBufferSize = 64 * 1024

// PassiveListener 是无影扫描器的被动 HTTP 正向代理监听器,
// 在本地端口监听 HTTP 流量,将请求转发到目标服务器(或上游代理),
// 并将捕获的请求/响应封装为 HTTPTransaction 推送到 trafficChan 供分析。
//
// PassiveListener 一次只能 Start 一次,Stop 后不可重启;
// 同一实例在运行期间可被多个 HTTP 连接并发使用。
type PassiveListener struct {
	// port 当前监听端口。
	port int
	// upstreamURL 上游代理地址(http://host:port),为空表示直连。
	upstreamURL string
	// upstreamBurp 指示上游代理是否为 Burp Suite(仅作标记用)。
	upstreamBurp bool
	// trafficChan 捕获事务的推送通道,由外部 PassiveScanner 提供。
	trafficChan chan<- *types.HTTPTransaction
	// logger 统一日志中心,严禁使用 log.Printf。
	logger *logger.Hub
	// server 内部 HTTP 服务器,负责处理转发逻辑。
	server *http.Server
	// listener 底层 TCP 监听器。
	listener net.Listener
	// started 标记是否已启动(atomic 访问)。
	started atomic.Bool
	// stopped 标记是否已停止(atomic 访问)。
	stopped atomic.Bool
	// mu 保护 server/listener 字段。
	mu sync.Mutex
}

// NewPassiveListener 创建一个新的 PassiveListener 实例。
// trafficChan 为推送捕获事务的通道(只写);logger 为 nil 时使用 logger.Default()。
func NewPassiveListener(trafficChan chan<- *types.HTTPTransaction, log *logger.Hub) *PassiveListener {
	if log == nil {
		log = logger.Default()
	}
	return &PassiveListener{
		trafficChan: trafficChan,
		logger:      log,
	}
}

// Port 返回当前监听端口,未启动时返回 0。
func (l *PassiveListener) Port() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.port
}

// UpstreamURL 返回当前配置的上游代理地址,未配置时返回空字符串。
func (l *PassiveListener) UpstreamURL() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.upstreamURL
}

// IsUpstreamBurp 返回上游代理是否标记为 Burp Suite。
func (l *PassiveListener) IsUpstreamBurp() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.upstreamBurp
}

// Start 启动 HTTP 正向代理监听。
// port 为监听端口(0 表示由系统自动选择);upstreamBurp 标记上游是否为 Burp;
// upstreamURL 为可选上游代理地址(形如 http://127.0.0.1:8080)。
// 重复启动返回错误。
func (l *PassiveListener) Start(port int, upstreamBurp bool, upstreamURL string) error {
	l.mu.Lock()
	if l.started.Load() {
		l.mu.Unlock()
		return errors.New("passive: listener already started")
	}
	if l.stopped.Load() {
		l.mu.Unlock()
		return errors.New("passive: listener already stopped, create a new one")
	}
	if upstreamURL != "" {
		if _, err := url.Parse(upstreamURL); err != nil {
			l.mu.Unlock()
			return fmt.Errorf("passive: invalid upstreamURL %q: %w", upstreamURL, err)
		}
	}
	l.port = port
	l.upstreamBurp = upstreamBurp
	l.upstreamURL = upstreamURL
	l.mu.Unlock()

	addr := fmt.Sprintf(":%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("passive: listen on %s: %w", addr, err)
	}
	// 实际分配的端口回写,支持 port=0 自动选择。
	l.mu.Lock()
	l.port = ln.Addr().(*net.TCPAddr).Port
	l.listener = ln
	l.mu.Unlock()

	srv := &http.Server{
		Handler:           l,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       0, // 隧道场景需较长读超时,改由隧道内部 deadline 控制
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
	}
	l.mu.Lock()
	l.server = srv
	l.mu.Unlock()
	l.started.Store(true)

	go func() {
		if err := srv.Serve(ln); err != nil && !l.stopped.Load() {
			l.logger.Error("passive.listener", fmt.Sprintf("serve error: %v", err))
		}
	}()
	l.logger.Info("passive.listener",
		fmt.Sprintf("listening on %s (upstream=%s upstreamBurp=%v)",
			ln.Addr().String(), upstreamURL, upstreamBurp))
	return nil
}

// Stop 优雅关闭监听器,等待在途请求处理完成或超时(5 秒)。
// 重复调用返回 nil。
func (l *PassiveListener) Stop() error {
	l.mu.Lock()
	srv := l.server
	ln := l.listener
	l.mu.Unlock()
	if srv == nil {
		return nil
	}
	l.stopped.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := srv.Shutdown(ctx)
	if ln != nil {
		_ = ln.Close()
	}
	l.started.Store(false)
	l.logger.Info("passive.listener", "listener stopped")
	return err
}

// ServeHTTP 实现 http.Handler,处理两种请求:
//   - CONNECT 方法:建立 HTTPS 隧道,不解密,仅记录元数据
//   - 普通 HTTP 请求:转发到目标,捕获请求/响应
func (l *PassiveListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		l.handleConnect(w, r)
		return
	}
	l.handleHTTP(w, r)
}

// handleConnect 处理 CONNECT 方法,建立到目标的 TCP 隧道(或经上游代理 CONNECT)。
// 不解密 TLS,仅记录 CONNECT 元数据(host:port)为一条 HTTPTransaction。
func (l *PassiveListener) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	if host == "" {
		http.Error(w, "missing host", http.StatusBadRequest)
		return
	}
	// 记录 CONNECT 元数据(无可读 body)。
	tx := &types.HTTPTransaction{
		ID:              uuid.NewString(),
		Method:          http.MethodConnect,
		URL:             "https://" + host,
		Headers:         flattenHeaders(r.Header, r.Host),
		Body:            nil,
		Response:        "CONNECT tunnel established",
		StatusCode:      http.StatusOK,
		ResponseHeaders: map[string]string{},
		ResponseBody:    nil,
		Timestamp:       time.Now(),
	}
	l.pushTransaction(tx)

	// 经上游代理或直连目标,获取到目标的 raw TCP 连接。
	targetConn, err := l.dialUpstream(host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer targetConn.Close()

	// 劫持客户端连接以做双向转发。
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		l.logger.Warn("passive.listener", fmt.Sprintf("hijack failed: %v", err))
		return
	}
	defer clientConn.Close()

	// 向客户端返回 200,告知隧道建立成功。
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// 若 bufio.Reader 中有缓冲数据(罕见),先转发到目标。
	if bufRW != nil {
		if br := bufRW.Reader; br != nil {
			if n := br.Buffered(); n > 0 {
				buf := make([]byte, n)
				_, _ = io.ReadFull(br, buf)
				_, _ = targetConn.Write(buf)
			}
		}
	}

	// 双向转发数据。
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, clientConn)
		// 半关闭,使对端收到 EOF。
		closeWrite(targetConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, targetConn)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

// handleHTTP 处理普通 HTTP 请求,转发到目标(或经上游代理),捕获请求/响应。
func (l *PassiveListener) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// 读取请求 body 以便记录与重放。
	var bodyBytes []byte
	if r.Body != nil {
		bodyBytes, _ = io.ReadAll(io.LimitReader(r.Body, maxPassiveBodyBytes))
		_ = r.Body.Close()
	}

	// 解析目标 URL,兼容绝对 URL 与相对 URL 两种形式。
	targetURL := r.URL.String()
	if !strings.Contains(targetURL, "://") {
		// 客户端发来绝对路径形式,需拼接 Host。
		targetURL = "http://" + r.Host + r.URL.RequestURI()
	}
	if r.URL.Host == "" {
		r.URL.Host = r.Host
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}

	// 构造转发请求。
	outReq, err := http.NewRequest(r.Method, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// 复制请求头(跳过 Per-connection 头)。
	for k, vs := range r.Header {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding",
			"upgrade", "proxy-authenticate", "proxy-authorization":
			continue
		}
		for _, v := range vs {
			outReq.Header.Add(k, v)
		}
	}
	if outReq.Header.Get("User-Agent") == "" {
		outReq.Header.Set("User-Agent", utils.RandomUserAgent())
	}

	// 使用配置好代理的 client 转发请求。
	client := l.buildHTTPClient()
	resp, err := client.Do(outReq)
	if err != nil {
		l.logger.Warn("passive.listener", fmt.Sprintf("forward %s error: %v", targetURL, err))
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveBodyBytes))

	// 将响应写回客户端(跳过 Per-connection 与 Transfer-Encoding 头)。
	for k, vs := range resp.Header {
		switch strings.ToLower(k) {
		case "connection", "keep-alive", "transfer-encoding", "content-length":
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	// 推送事务到分析通道。
	tx := &types.HTTPTransaction{
		ID:              uuid.NewString(),
		Method:          r.Method,
		URL:             targetURL,
		Headers:         flattenHeaders(r.Header, r.Host),
		Body:            bodyBytes,
		Response:        resp.Status,
		StatusCode:      resp.StatusCode,
		ResponseHeaders: flattenHeaders(resp.Header, ""),
		ResponseBody:    respBody,
		Timestamp:       time.Now(),
	}
	l.pushTransaction(tx)
}

// dialUpstream 建立到 host:port 的连接。
// 配置上游代理时,经 HTTP CONNECT 代理隧道拨号;否则直连。
func (l *PassiveListener) dialUpstream(host string) (net.Conn, error) {
	l.mu.Lock()
	upstream := l.upstreamURL
	l.mu.Unlock()
	if upstream == "" {
		conn, err := net.DialTimeout("tcp", host, 30*time.Second)
		if err != nil {
			return nil, fmt.Errorf("passive: dial target %s: %w", host, err)
		}
		return conn, nil
	}
	// 经上游 HTTP 代理建立 CONNECT 隧道。
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, fmt.Errorf("passive: parse upstream url: %w", err)
	}
	proxyAddr := u.Host
	if proxyAddr == "" {
		proxyAddr = u.Path
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("passive: dial upstream %s: %w", proxyAddr, err)
	}
	// 发送 CONNECT 请求。
	reqLine := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n"
	if u.User != nil {
		// 内嵌 Basic 认证。
		if pass, ok := u.User.Password(); ok {
			cred := u.User.Username() + ":" + pass
			enc := base64.StdEncoding.EncodeToString([]byte(cred))
			reqLine += "Proxy-Authorization: Basic " + enc + "\r\n"
		}
	}
	reqLine += "\r\n"
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("passive: write CONNECT to upstream: %w", err)
	}
	// 读取并校验上游响应。
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("passive: read CONNECT status: %w", err)
	}
	if !strings.Contains(statusLine, " 200 ") {
		_ = conn.Close()
		return nil, fmt.Errorf("passive: upstream CONNECT failed: %s", strings.TrimSpace(statusLine))
	}
	// 读取剩余头部直到空行。
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("passive: read CONNECT headers: %w", err)
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	// 包装为 bufferedConn 以保留 bufio 中可能已缓冲的字节。
	return &bufferedConn{r: br, Conn: conn}, nil
}

// buildHTTPClient 根据是否配置上游代理构造 *http.Client。
// 上游代理为 HTTP 形式;直连场景使用默认 Transport。
func (l *PassiveListener) buildHTTPClient() *http.Client {
	l.mu.Lock()
	upstream := l.upstreamURL
	l.mu.Unlock()
	transport := &http.Transport{
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		// 跟随重定向由默认行为处理。
		DisableKeepAlives: false,
	}
	if upstream != "" {
		u, err := url.Parse(upstream)
		if err == nil {
			transport.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		// 不自动跟随重定向,以便被动捕获原始响应。
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// pushTransaction 非阻塞地将事务推送到 trafficChan。
// 通道满时丢弃事务以避免阻塞代理转发,并记录 WARN 日志。
func (l *PassiveListener) pushTransaction(tx *types.HTTPTransaction) {
	if l.trafficChan == nil || tx == nil {
		return
	}
	select {
	case l.trafficChan <- tx:
	default:
		l.logger.Warn("passive.listener", "traffic channel full, transaction dropped")
	}
}

// flattenHeaders 将 http.Header 转换为 map[string]string,只取每个 key 的首个值。
// extraHost 为非空时插入 "Host" 键(对请求场景)。
func flattenHeaders(h http.Header, extraHost string) map[string]string {
	out := make(map[string]string, len(h)+1)
	for k, vs := range h {
		if len(vs) == 0 {
			continue
		}
		out[k] = vs[0]
	}
	if extraHost != "" {
		if _, ok := out["Host"]; !ok {
			out["Host"] = extraHost
		}
	}
	return out
}

// closeWrite 调用 net.Conn 的 CloseWrite(若支持)以发送 EOF。
// 不支持的连接类型静默跳过。
func closeWrite(c net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// bufferedConn 包装 net.Conn 与 bufio.Reader,使后续 Read 优先消费
// bufio 已缓冲的字节,避免隧道数据丢失。
type bufferedConn struct {
	r *bufio.Reader
	net.Conn
}

// Read 优先从 bufio.Reader 读取,利用其内部缓冲。
func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
