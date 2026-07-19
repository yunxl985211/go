// http_tunnel.go 实现基于 HTTP POST 的隧道,将原始 TCP 流量封装到
// HTTP POST 请求体中传输到隧道服务端,服务端解码后转发到真实目标,
// 并将目标响应封装回 HTTP 响应体返回给客户端。
//
// 特性:
//   - AES-GCM 加密(密钥由 config.Auth 经 SHA-256 派生,Auth 为空时跳过加密)
//   - gzip 压缩(可由 config.Options["compress"]=false 关闭,默认开启)
//   - 自动重连(指数退避,初始 500ms,上限 30s)
//   - 可选内置服务端(由 config.Options["server"]=true 启用,用于演示与测试)
package tunnel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// HTTP 隧道默认参数。
const (
	// httpDefaultServerTimeout 服务端单次请求处理超时(含目标拨号与读取响应)。
	httpDefaultServerTimeout = 30 * time.Second
	// httpReconnectInitial 自动重连初始退避。
	httpReconnectInitial = 500 * time.Millisecond
	// httpReconnectMax 自动重连最大退避。
	httpReconnectMax = 30 * time.Second
	// httpMaxFrame 单帧数据上限,避免单次 POST 体积过大。
	httpMaxFrame = 64 * 1024
)

// HTTPTunnel 通过 HTTP POST 封装传输 TCP 流量。
//
// 客户端在 LocalAddr 监听 TCP,接受本地应用连接,将每个连接的数据
// 经 gzip + AES-GCM 加密后作为 HTTP POST Body 发往 RemoteAddr(隧道服务端);
// 服务端解密解压后写入到真实目标连接,读取响应再加密压缩返回。
//
// 同一 HTTPTunnel 实例可同时承担客户端与服务端角色(演示模式),
// 由 Start 配置决定。
type HTTPTunnel struct {
	base tunnelBase

	mu sync.Mutex
	// status 当前隧道状态,受 mu 保护。
	status TunnelStatus
	// listener 客户端监听器,受 mu 保护。
	listener net.Listener
	// server 内置 HTTP 服务端,受 mu 保护。
	server *http.Server
	// serverListener 内置服务端监听器,受 mu 保护。
	serverListener net.Listener
	// sessions 服务端会话表,sessionID -> *httpSession。
	sessions sync.Map
	// stop 取消函数,停止所有 goroutine。
	stop context.CancelFunc
	// stopMu 保护 stop 字段的设置与调用。
	stopMu sync.Mutex
	// encryptKey 32 字节 AES-256 密钥,Auth 为空时为 nil 表示不加密。
	encryptKey []byte
	// compress 是否启用 gzip 压缩。
	compress bool
	// onStatus 状态变更回调,由 Manager 注入,可为 nil。
	onStatus setStatusFunc
}

// httpSession 是服务端维护的单个隧道会话,持有到真实目标的 net.Conn。
type httpSession struct {
	conn    net.Conn
	mu      sync.Mutex
	created time.Time
}

// NewHTTPTunnel 创建一个新的 HTTP 隧道实例。
// id 为隧道唯一标识;tunType 应为 "http";log 为 nil 时使用 logger.Default()。
// 该构造函数仅初始化字段,不启动任何网络监听。
func NewHTTPTunnel(id string, log *logger.Hub) *HTTPTunnel {
	if log == nil {
		log = logger.Default()
	}
	return &HTTPTunnel{
		base: tunnelBase{
			id:        id,
			tunType:   "http",
			createdAt: time.Now().Unix(),
			logger:    log,
		},
		status:   StatusStopped,
		compress: true,
	}
}

// SetStatusCallback 注入状态变更回调,由 Manager 在创建隧道后调用。
// 回调在状态变化时被触发,用于将事件转发到 eventChan 通知前端。
func (t *HTTPTunnel) SetStatusCallback(cb setStatusFunc) {
	t.onStatus = cb
}

// Type 返回隧道类型 "http"。
func (t *HTTPTunnel) Type() string { return "http" }

// Status 返回当前隧道状态,协程安全。
func (t *HTTPTunnel) Status() TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Info 返回隧道运行时信息快照,协程安全。
func (t *HTTPTunnel) Info() types.TunnelInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	return types.TunnelInfo{
		ID:         t.base.id,
		Type:       t.base.tunType,
		Status:     statusString(t.status),
		LocalAddr:  t.base.localAddr,
		RemoteAddr: t.base.remoteAddr,
		CreatedAt:  time.Unix(t.base.createdAt, 0),
	}
}

// setStatus 在持锁状态下更新状态并触发回调。
func (t *HTTPTunnel) setStatus(s TunnelStatus) {
	t.mu.Lock()
	prev := t.status
	t.status = s
	cb := t.onStatus
	t.mu.Unlock()
	if cb != nil && prev != s {
		cb(t.base.id, s)
	}
}

// Start 启动 HTTP 隧道。
//
// 配置约定:
//   - config.LocalAddr: 客户端 TCP 监听地址(如 "127.0.0.1:8081")
//   - config.RemoteAddr: 隧道服务端 URL(如 "http://127.0.0.1:8082/tunnel")
//   - config.Auth: 用于派生 AES-GCM 密钥,为空则不加密
//   - config.Options["compress"]: bool,默认 true
//   - config.Options["server"]: bool,是否同时启动内置服务端(演示)
//   - config.Options["server_addr"]: string,内置服务端监听地址
//   - config.Options["target"]: string,内置服务端转发到的真实目标(host:port)
//
// Start 在客户端监听器启动后返回,转发逻辑在后台 goroutine 中执行。
// 重复 Start 返回错误。
func (t *HTTPTunnel) Start(config types.TunnelConfig) error {
	t.mu.Lock()
	if t.status != StatusStopped && t.status != StatusError {
		t.mu.Unlock()
		return errors.New("http_tunnel: already running")
	}
	t.status = StatusStarting
	t.base.localAddr = config.LocalAddr
	t.base.remoteAddr = config.RemoteAddr
	t.encryptKey = deriveAESKey(config.Auth)
	t.compress = true
	if v, ok := config.Options["compress"]; ok {
		if b, ok := v.(bool); ok {
			t.compress = b
		}
	}
	t.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.stopMu.Lock()
	t.stop = cancel
	t.stopMu.Unlock()

	// 可选启动内置服务端。
	if serverEnabled := boolOption(config.Options, "server"); serverEnabled {
		serverAddr, _ := config.Options["server_addr"].(string)
		target, _ := config.Options["target"].(string)
		if serverAddr == "" {
			serverAddr = config.RemoteAddr
		}
		if err := t.startServer(ctx, serverAddr, target); err != nil {
			t.setStatus(StatusError)
			t.base.logger.Error("tunnel.http", "start server failed: "+err.Error())
			return fmt.Errorf("http_tunnel: start server: %w", err)
		}
	}

	// 启动客户端监听。
	ln, err := net.Listen("tcp", config.LocalAddr)
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.http", "listen failed: "+err.Error())
		return fmt.Errorf("http_tunnel: listen %s: %w", config.LocalAddr, err)
	}
	t.mu.Lock()
	t.listener = ln
	t.status = StatusRunning
	t.mu.Unlock()
	t.setStatus(StatusRunning)
	t.base.logger.Info("tunnel.http",
		fmt.Sprintf("HTTP 隧道客户端已启动,监听 %s,远端 %s", config.LocalAddr, config.RemoteAddr))

	go t.acceptLoop(ctx, ln, config)
	return nil
}

// acceptLoop 接受本地连接,为每个连接启动转发 goroutine。
// ctx 取消时关闭监听器并退出。
func (t *HTTPTunnel) acceptLoop(ctx context.Context, ln net.Listener, config types.TunnelConfig) {
	defer func() {
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.http", "accept failed: "+err.Error())
			return
		}
		go t.handleClient(ctx, conn, config)
	}
}

// handleClient 处理一个本地连接:循环读取本地数据,POST 到隧道服务端,
// 将响应写回本地连接。失败时按指数退避重连。
func (t *HTTPTunnel) handleClient(ctx context.Context, conn net.Conn, config types.TunnelConfig) {
	defer func() { _ = conn.Close() }()
	sessionID := randomHexID(8)
	target, _ := config.Options["target"].(string)
	client := &http.Client{Timeout: 0} // 流式长连接由 ctx 控制

	backoff := httpReconnectInitial
	buf := make([]byte, httpMaxFrame)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				// 本地连接关闭,发送 close 通知服务端。
				_ = t.postClose(client, config.RemoteAddr, sessionID)
				return
			}
			t.base.logger.Warn("tunnel.http",
				fmt.Sprintf("本地连接读取失败: %v,准备重试", err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < httpReconnectMax {
					backoff *= 2
				}
			}
			continue
		}
		if n == 0 {
			continue
		}
		// 重置退避:成功读取后下次错误从初始值开始。
		backoff = httpReconnectInitial
		payload, perr := t.encodePayload(buf[:n])
		if perr != nil {
			t.base.logger.Error("tunnel.http", "encode payload failed: "+perr.Error())
			continue
		}
		resp, rerr := t.postData(client, config.RemoteAddr, sessionID, target, payload)
		if rerr != nil {
			t.base.logger.Warn("tunnel.http",
				fmt.Sprintf("POST 隧道服务端失败: %v,重试中", rerr))
			t.setStatus(StatusReconnecting)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < httpReconnectMax {
					backoff *= 2
				}
			}
			continue
		}
		t.setStatus(StatusRunning)
		if len(resp) > 0 {
			decoded, derr := t.decodePayload(resp)
			if derr != nil {
				t.base.logger.Warn("tunnel.http", "decode response failed: "+derr.Error())
			} else if _, werr := conn.Write(decoded); werr != nil {
				t.base.logger.Warn("tunnel.http", "write to local conn failed: "+werr.Error())
				return
			}
		}
	}
}

// postData 向隧道服务端发送一次 POST 请求,携带编码后的 payload,返回响应体。
// sessionID 标识会话;target 在首次请求时用于建立到真实目标的连接。
func (t *HTTPTunnel) postData(client *http.Client, serverURL, sessionID, target string, payload []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, serverURL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("X-Tunnel-Session", sessionID)
	if target != "" {
		req.Header.Set("X-Tunnel-Target", target)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if t.compress {
		req.Header.Set("X-Tunnel-Compress", "gzip")
	}
	if t.encryptKey != nil {
		req.Header.Set("X-Tunnel-Encrypt", "aes-gcm")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, httpMaxFrame*4))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return body, nil
}

// postClose 通知服务端关闭会话,失败时忽略错误。
func (t *HTTPTunnel) postClose(client *http.Client, serverURL, sessionID string) error {
	req, err := http.NewRequest(http.MethodPost, serverURL, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	req.Header.Set("X-Tunnel-Session", sessionID)
	req.Header.Set("X-Tunnel-Close", "1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// startServer 启动内置 HTTP 服务端,监听 serverAddr,转发到 target。
// 服务端在后台 goroutine 中运行,ctx 取消时优雅关闭。
func (t *HTTPTunnel) startServer(ctx context.Context, serverAddr, target string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.handleServer(w, r, target)
	})
	ln, err := net.Listen("tcp", serverAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", serverAddr, err)
	}
	srv := &http.Server{
		Handler:      mux,
		ReadTimeout:  httpDefaultServerTimeout,
		WriteTimeout: httpDefaultServerTimeout,
	}
	t.mu.Lock()
	t.server = srv
	t.serverListener = ln
	t.mu.Unlock()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.base.logger.Error("tunnel.http", "server exited: "+err.Error())
		}
	}()
	return nil
}

// handleServer 处理服务端单个 HTTP 请求:
//   - 解密解压请求体
//   - 若首次请求则按 X-Tunnel-Target 拨号建立到目标的连接
//   - 将数据写入目标连接,读取响应
//   - 加密压缩响应后返回
//
// X-Tunnel-Close=1 时关闭并清理会话。
func (t *HTTPTunnel) handleServer(w http.ResponseWriter, r *http.Request, defaultTarget string) {
	sessionID := r.Header.Get("X-Tunnel-Session")
	if sessionID == "" {
		http.Error(w, "missing session", http.StatusBadRequest)
		return
	}
	if r.Header.Get("X-Tunnel-Close") == "1" {
		if v, ok := t.sessions.LoadAndDelete(sessionID); ok {
			_ = v.(*httpSession).conn.Close()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, httpMaxFrame*4))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	payload, derr := t.decodePayload(body)
	if derr != nil {
		http.Error(w, "decode payload failed: "+derr.Error(), http.StatusBadRequest)
		return
	}
	sess := t.getOrCreateSession(sessionID, r.Header.Get("X-Tunnel-Target"), defaultTarget)
	if sess == nil {
		http.Error(w, "dial target failed", http.StatusBadGateway)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(payload) > 0 {
		if _, werr := sess.conn.Write(payload); werr != nil {
			t.base.logger.Warn("tunnel.http", "write to target failed: "+werr.Error())
			http.Error(w, "write target failed", http.StatusBadGateway)
			return
		}
	}
	// 非阻塞读取目标响应。
	_ = sess.conn.SetReadDeadline(time.Now().Add(httpDefaultServerTimeout / 2))
	respBuf := make([]byte, httpMaxFrame)
	n, _ := sess.conn.Read(respBuf)
	_ = sess.conn.SetReadDeadline(time.Time{})
	var encoded []byte
	if n > 0 {
		encoded, err = t.encodePayload(respBuf[:n])
		if err != nil {
			http.Error(w, "encode response failed", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(encoded)
}

// getOrCreateSession 按 sessionID 查找或建立会话,target 优先取请求头,
// 其次取 defaultTarget。
func (t *HTTPTunnel) getOrCreateSession(sessionID, target, defaultTarget string) *httpSession {
	if v, ok := t.sessions.Load(sessionID); ok {
		return v.(*httpSession)
	}
	if target == "" {
		target = defaultTarget
	}
	if target == "" {
		t.base.logger.Warn("tunnel.http", "no target specified for new session")
		return nil
	}
	conn, err := net.DialTimeout("tcp", target, httpDefaultServerTimeout)
	if err != nil {
		t.base.logger.Warn("tunnel.http", "dial target "+target+" failed: "+err.Error())
		return nil
	}
	sess := &httpSession{conn: conn, created: time.Now()}
	actual, loaded := t.sessions.LoadOrStore(sessionID, sess)
	if loaded {
		_ = conn.Close()
		return actual.(*httpSession)
	}
	return sess
}

// Stop 停止 HTTP 隧道,关闭客户端监听器、内置服务端与所有会话。
// 重复调用安全返回 nil。
func (t *HTTPTunnel) Stop() error {
	t.stopMu.Lock()
	if t.stop != nil {
		t.stop()
		t.stop = nil
	}
	t.stopMu.Unlock()
	t.mu.Lock()
	if t.listener != nil {
		_ = t.listener.Close()
		t.listener = nil
	}
	if t.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = t.server.Shutdown(ctx)
		cancel()
		t.server = nil
	}
	if t.serverListener != nil {
		_ = t.serverListener.Close()
		t.serverListener = nil
	}
	t.status = StatusStopped
	t.mu.Unlock()
	// 清理会话。
	t.sessions.Range(func(k, v interface{}) bool {
		_ = v.(*httpSession).conn.Close()
		t.sessions.Delete(k)
		return true
	})
	t.setStatus(StatusStopped)
	t.base.logger.Info("tunnel.http", "HTTP 隧道已停止")
	return nil
}

// encodePayload 应用 gzip(若启用)与 AES-GCM 加密(若启用)到输入数据。
// 加密时 nonce 前置到密文前。
func (t *HTTPTunnel) encodePayload(data []byte) ([]byte, error) {
	out := data
	if t.compress {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(data); err != nil {
			return nil, fmt.Errorf("gzip write: %w", err)
		}
		if err := gz.Close(); err != nil {
			return nil, fmt.Errorf("gzip close: %w", err)
		}
		out = buf.Bytes()
	}
	if t.encryptKey != nil {
		block, err := aes.NewCipher(t.encryptKey)
		if err != nil {
			return nil, fmt.Errorf("aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("gcm: %w", err)
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("nonce: %w", err)
		}
		sealed := gcm.Seal(nonce, nonce, out, nil)
		out = sealed
	}
	return out, nil
}

// decodePayload 是 encodePayload 的逆操作,先解密再解压。
func (t *HTTPTunnel) decodePayload(data []byte) ([]byte, error) {
	out := data
	if t.encryptKey != nil {
		block, err := aes.NewCipher(t.encryptKey)
		if err != nil {
			return nil, fmt.Errorf("aes cipher: %w", err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("gcm: %w", err)
		}
		ns := gcm.NonceSize()
		if len(out) < ns {
			return nil, errors.New("payload too short for nonce")
		}
		nonce, ciphertext := out[:ns], out[ns:]
		plain, err := gcm.Open(nil, nonce, ciphertext, nil)
		if err != nil {
			return nil, fmt.Errorf("gcm open: %w", err)
		}
		out = plain
	}
	if t.compress {
		gz, err := gzip.NewReader(bytes.NewReader(out))
		if err != nil {
			return nil, fmt.Errorf("gzip reader: %w", err)
		}
		defer func() { _ = gz.Close() }()
		plain, err := io.ReadAll(io.LimitReader(gz, httpMaxFrame*8))
		if err != nil {
			return nil, fmt.Errorf("gzip read: %w", err)
		}
		out = plain
	}
	return out, nil
}

// deriveAESKey 通过 SHA-256(secret) 派生 32 字节 AES-256 密钥。
// secret 为空时返回 nil,表示不启用加密。
func deriveAESKey(secret string) []byte {
	if secret == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// boolOption 从 Options 映射中安全读取布尔值,缺省返回 false。
func boolOption(opts map[string]interface{}, key string) bool {
	v, ok := opts[key]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(x)
		return b
	case int:
		return x != 0
	case float64:
		return x != 0
	default:
		return false
	}
}

// randomHexID 生成 n 字节随机十六进制字符串,用作 session ID。
func randomHexID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	const hex = "0123456789abcdef"
	out := make([]byte, n*2)
	for i, x := range b {
		out[i*2] = hex[x>>4]
		out[i*2+1] = hex[x&0x0f]
	}
	return string(out)
}

// 编译期保证 HTTPTunnel 实现 Tunnel 接口。
var _ Tunnel = (*HTTPTunnel)(nil)
