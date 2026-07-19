// websocket_tunnel.go 实现基于 WebSocket 长连接的隧道,通过 WebSocket
// 双向消息传递攻击流量,可在只允许 HTTP/WebSocket 出网的环境中转发 TCP 流量。
//
// 特性:
//   - 客户端在 LocalAddr 监听 TCP,每个连接映射为一条 WebSocket 长连接
//   - 服务端将 WebSocket 消息转发到真实目标,反之亦然
//   - 心跳保活(周期性 ping)
//   - 自动重连(指数退避)
//   - 使用 github.com/gorilla/websocket
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// WebSocket 隧道默认参数。
const (
	// wsHeartbeatInterval 心跳发送间隔。
	wsHeartbeatInterval = 15 * time.Second
	// wsWriteTimeout 单条消息写超时。
	wsWriteTimeout = 10 * time.Second
	// wsReadDeadline 读超时(由心跳续期)。
	wsReadDeadline = 45 * time.Second
	// wsReconnectInitial 自动重连初始退避。
	wsReconnectInitial = 500 * time.Millisecond
	// wsReconnectMax 自动重连最大退避。
	wsReconnectMax = 30 * time.Second
	// wsMaxFrame 单帧数据上限。
	wsMaxFrame = 32 * 1024
)

// wsDialer 是 gorilla/websocket 的 Upgrader,放宽 Origin 校验以便隧道使用。
var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// WebsocketTunnel 通过 WebSocket 长连接封装传输 TCP 流量。
//
// 客户端在 LocalAddr 监听 TCP,接受本地应用连接,为每个连接建立一条到
// RemoteAddr(ws://host:port/path) 的 WebSocket 长连接;上行数据通过
// WebSocket 文本/二进制消息发送,下行数据通过读取消息获得。
// 服务端在 RemoteAddr 监听 HTTP,握手升级为 WebSocket,将消息转发到真实目标。
type WebsocketTunnel struct {
	base tunnelBase

	mu sync.Mutex
	// status 当前隧道状态。
	status TunnelStatus
	// listener 客户端 TCP 监听器。
	listener net.Listener
	// server 内置 HTTP 服务端。
	server *http.Server
	// serverListener 服务端监听器。
	serverListener net.Listener
	// sessions 服务端会话表,sessionID -> *wsSession。
	sessions sync.Map
	// stop 取消函数。
	stop context.CancelFunc
	stopMu sync.Mutex
	// onStatus 状态变更回调。
	onStatus setStatusFunc
}

// wsSession 服务端会话,持有到真实目标的 net.Conn。
type wsSession struct {
	conn    net.Conn
	mu      sync.Mutex
	created time.Time
}

// NewWebsocketTunnel 创建一个新的 WebSocket 隧道实例。
// id 为隧道唯一标识;log 为 nil 时使用 logger.Default()。
func NewWebsocketTunnel(id string, log *logger.Hub) *WebsocketTunnel {
	if log == nil {
		log = logger.Default()
	}
	return &WebsocketTunnel{
		base: tunnelBase{
			id:        id,
			tunType:   "websocket",
			createdAt: time.Now().Unix(),
			logger:    log,
		},
		status: StatusStopped,
	}
}

// SetStatusCallback 注入状态变更回调。
func (t *WebsocketTunnel) SetStatusCallback(cb setStatusFunc) {
	t.onStatus = cb
}

// Type 返回隧道类型 "websocket"。
func (t *WebsocketTunnel) Type() string { return "websocket" }

// Status 返回当前隧道状态,协程安全。
func (t *WebsocketTunnel) Status() TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Info 返回隧道运行时信息快照,协程安全。
func (t *WebsocketTunnel) Info() types.TunnelInfo {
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

// setStatus 更新状态并触发回调。
func (t *WebsocketTunnel) setStatus(s TunnelStatus) {
	t.mu.Lock()
	prev := t.status
	t.status = s
	cb := t.onStatus
	t.mu.Unlock()
	if cb != nil && prev != s {
		cb(t.base.id, s)
	}
}

// Start 启动 WebSocket 隧道。
//
// 配置约定:
//   - config.LocalAddr: 客户端 TCP 监听地址(如 "127.0.0.1:8070")
//   - config.RemoteAddr: WebSocket 服务端 URL(如 "ws://127.0.0.1:8071/tunnel")
//   - config.Options["server"]: bool,是否同时启动内置服务端(演示)
//   - config.Options["server_addr"]: string,内置服务端监听地址(如 "127.0.0.1:8071")
//   - config.Options["target"]: string,内置服务端转发到的真实目标(host:port)
//
// Start 在监听启动后返回,转发逻辑在后台 goroutine 中执行。
// 重复 Start 返回错误。
func (t *WebsocketTunnel) Start(config types.TunnelConfig) error {
	t.mu.Lock()
	if t.status != StatusStopped && t.status != StatusError {
		t.mu.Unlock()
		return errors.New("websocket_tunnel: already running")
	}
	t.status = StatusStarting
	t.base.localAddr = config.LocalAddr
	t.base.remoteAddr = config.RemoteAddr
	t.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.stopMu.Lock()
	t.stop = cancel
	t.stopMu.Unlock()

	if serverEnabled := boolOption(config.Options, "server"); serverEnabled {
		serverAddr, _ := config.Options["server_addr"].(string)
		target, _ := config.Options["target"].(string)
		if serverAddr == "" {
			serverAddr = config.RemoteAddr
		}
		if err := t.startWSServer(ctx, serverAddr, target); err != nil {
			t.setStatus(StatusError)
			t.base.logger.Error("tunnel.websocket", "start server failed: "+err.Error())
			return fmt.Errorf("websocket_tunnel: start server: %w", err)
		}
	}

	ln, err := net.Listen("tcp", config.LocalAddr)
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.websocket", "listen failed: "+err.Error())
		return fmt.Errorf("websocket_tunnel: listen %s: %w", config.LocalAddr, err)
	}
	t.mu.Lock()
	t.listener = ln
	t.status = StatusRunning
	t.mu.Unlock()
	t.setStatus(StatusRunning)
	t.base.logger.Info("tunnel.websocket",
		fmt.Sprintf("WebSocket 隧道客户端已启动,监听 %s,远端 %s", config.LocalAddr, config.RemoteAddr))

	go t.wsAcceptLoop(ctx, ln, config)
	return nil
}

// wsAcceptLoop 接受本地 TCP 连接,为每个连接启动转发 goroutine。
func (t *WebsocketTunnel) wsAcceptLoop(ctx context.Context, ln net.Listener, config types.TunnelConfig) {
	defer func() { _ = ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.websocket", "accept failed: "+err.Error())
			return
		}
		go t.handleWSClient(ctx, conn, config)
	}
}

// handleWSClient 处理一个本地连接:建立 WebSocket,双向桥接本地 TCP 与 WS。
// 连接断开时按指数退避重连,重连成功后继续转发。
func (t *WebsocketTunnel) handleWSClient(ctx context.Context, conn net.Conn, config types.TunnelConfig) {
	defer func() { _ = conn.Close() }()
	target, _ := config.Options["target"].(string)
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
	}
	backoff := wsReconnectInitial
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		ws, _, err := dialer.Dial(config.RemoteAddr, nil)
		if err != nil {
			t.base.logger.Warn("tunnel.websocket", "dial ws failed: "+err.Error())
			t.setStatus(StatusReconnecting)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < wsReconnectMax {
					backoff *= 2
				}
			}
			continue
		}
		t.setStatus(StatusRunning)
		backoff = wsReconnectInitial
		if target != "" {
			// 通过首条消息告知服务端真实目标。
			_ = ws.WriteControl(websocket.TextMessage,
				[]byte("__TARGET__:"+target), time.Now().Add(wsWriteTimeout))
		}
		t.bridgeWS(ctx, conn, ws)
		_ = ws.Close()
		// 本地连接已断开则退出,否则重连。
		if isConnClosed(conn) {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

// bridgeWS 在本地 TCP 连接与 WebSocket 之间双向桥接,直到任一方断开。
// 包含周期性 ping 心跳保活。
func (t *WebsocketTunnel) bridgeWS(ctx context.Context, conn net.Conn, ws *websocket.Conn) {
	done := make(chan struct{})
	var once sync.Once
	closeOnce := func() { once.Do(func() { close(done) }) }

	// 本地 -> WS。
	go func() {
		defer closeOnce()
		buf := make([]byte, wsMaxFrame)
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			default:
			}
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
				return
			}
		}
	}()

	// WS -> 本地。
	go func() {
		defer closeOnce()
		_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
		ws.SetPongHandler(func(string) error {
			_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
			return nil
		})
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			default:
			}
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			if _, werr := conn.Write(data); werr != nil {
				return
			}
		}
	}()

	// 心跳。
	ticker := time.NewTicker(wsHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			_ = ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsWriteTimeout))
		}
	}
}

// startWSServer 启动内置 WebSocket 服务端。
func (t *WebsocketTunnel) startWSServer(ctx context.Context, serverAddr, target string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.handleWSServer(w, r, target)
	})
	ln, err := net.Listen("tcp", serverAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", serverAddr, err)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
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
			t.base.logger.Error("tunnel.websocket", "server exited: "+err.Error())
		}
	}()
	return nil
}

// handleWSServer 处理 WebSocket 升级请求,建立 WS 后将消息桥接到真实目标。
func (t *WebsocketTunnel) handleWSServer(w http.ResponseWriter, r *http.Request, defaultTarget string) {
	ws, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		t.base.logger.Warn("tunnel.websocket", "upgrade failed: "+err.Error())
		return
	}
	defer ws.Close()
	// 等待首条消息,可能包含 __TARGET__:host:port 指令。
	target := defaultTarget
	_ = ws.SetReadDeadline(time.Now().Add(wsReadDeadline))
	_, first, err := ws.ReadMessage()
	if err == nil {
		if tStr := parseTargetDirective(first); tStr != "" {
			target = tStr
		} else if len(first) > 0 {
			// 首条消息非指令,稍后转发到目标。
		}
	}
	_ = ws.SetReadDeadline(time.Time{})
	if target == "" {
		t.base.logger.Warn("tunnel.websocket", "no target for new session")
		return
	}
	tcpConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		t.base.logger.Warn("tunnel.websocket", "dial target "+target+" failed: "+err.Error())
		return
	}
	defer func() { _ = tcpConn.Close() }()
	// 转发首条非指令消息。
	if len(first) > 0 && parseTargetDirective(first) == "" {
		_, _ = tcpConn.Write(first)
	}
	done := make(chan struct{})
	var once sync.Once
	closeOnce := func() { once.Do(func() { close(done) }) }
	// WS -> TCP。
	go func() {
		defer closeOnce()
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			if _, werr := tcpConn.Write(data); werr != nil {
				return
			}
		}
	}()
	// TCP -> WS。
	go func() {
		defer closeOnce()
		buf := make([]byte, wsMaxFrame)
		for {
			n, err := tcpConn.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
				return
			}
		}
	}()
	<-done
}

// parseTargetDirective 检查消息是否为 __TARGET__:host:port 指令,返回目标地址。
// 不是指令时返回空字符串。
func parseTargetDirective(msg []byte) string {
	const prefix = "__TARGET__:"
	if len(msg) <= len(prefix) {
		return ""
	}
	if string(msg[:len(prefix)]) != prefix {
		return ""
	}
	return string(msg[len(prefix):])
}

// isConnClosed 检查连接是否已关闭(通过非阻塞读取 0 字节测试)。
func isConnClosed(conn net.Conn) bool {
	_ = conn.SetReadDeadline(time.Now())
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	return err != nil
}

// Stop 停止 WebSocket 隧道。
func (t *WebsocketTunnel) Stop() error {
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
	t.sessions.Range(func(k, v interface{}) bool {
		_ = v.(*wsSession).conn.Close()
		t.sessions.Delete(k)
		return true
	})
	t.setStatus(StatusStopped)
	t.base.logger.Info("tunnel.websocket", "WebSocket 隧道已停止")
	return nil
}

// 编译期保证 WebsocketTunnel 实现 Tunnel 接口。
var _ Tunnel = (*WebsocketTunnel)(nil)
