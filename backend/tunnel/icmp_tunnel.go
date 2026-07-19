// icmp_tunnel.go 实现基于 ICMP Echo Request/Reply 的隧道,将载荷嵌入
// ICMP 数据字段进行传输,可穿透只允许 ICMP 出网的环境。
//
// 跨平台策略:
//   - Linux: 通过 net.ListenPacket("ip4:icmp", ...) 使用 raw socket,
//     需 root/CAP_NET_RAW 权限。
//   - Windows/macOS 及其他平台: 优雅降级,Start 返回错误明确说明需要
//     root/管理员权限或仅支持 Linux。
//
// 平台特定的 raw socket 实现见 icmp_tunnel_linux.go,
// 非 Linux 平台的降级实现见 icmp_tunnel_other.go。
package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// ICMP 隧道默认参数。
const (
	// icmpEchoType ICMP Echo Request 类型(8)。
	icmpEchoType = 8
	// icmpEchoReplyType ICMP Echo Reply 类型(0)。
	icmpEchoReplyType = 0
	// icmpMaxFrame 单帧 ICMP 载荷上限(避免超过 MTU)。
	icmpMaxFrame = 1400
	// icmpReadTimeout ICMP 读超时。
	icmpReadTimeout = 5 * time.Second
	// icmpReconnectInitial 自动重连初始退避。
	icmpReconnectInitial = 500 * time.Millisecond
	// icmpReconnectMax 自动重连最大退避。
	icmpReconnectMax = 30 * time.Second
)

// ICMPTunnel 通过 ICMP Echo Request/Reply 封装传输 TCP 流量。
//
// 客户端在 LocalAddr 监听 TCP,接受本地应用连接,将数据嵌入 ICMP Echo
// Request 的 data 字段发送到 RemoteAddr(IP);服务端通过 raw socket
// 接收 ICMP Echo Request,提取数据转发到真实目标,并将响应嵌入 ICMP
// Echo Reply 返回。
//
// Linux 平台需 root/CAP_NET_RAW 权限;非 Linux 平台 Start 返回错误。
type ICMPTunnel struct {
	base tunnelBase

	mu sync.Mutex
	// status 当前隧道状态。
	status TunnelStatus
	// listener 客户端 TCP 监听器。
	listener net.Listener
	// packetConn 平台特定 raw socket(服务端模式)。
	packetConn net.PacketConn
	// sessions 服务端会话表,sessionID -> *icmpSession。
	sessions sync.Map
	// stop 取消函数。
	stop context.CancelFunc
	stopMu sync.Mutex
	// onStatus 状态变更回调。
	onStatus setStatusFunc
}

// icmpSession 服务端会话,持有到真实目标的 net.Conn。
type icmpSession struct {
	conn    net.Conn
	mu      sync.Mutex
	created time.Time
}

// NewICMPTunnel 创建一个新的 ICMP 隧道实例。
// id 为隧道唯一标识;log 为 nil 时使用 logger.Default()。
func NewICMPTunnel(id string, log *logger.Hub) *ICMPTunnel {
	if log == nil {
		log = logger.Default()
	}
	return &ICMPTunnel{
		base: tunnelBase{
			id:        id,
			tunType:   "icmp",
			createdAt: time.Now().Unix(),
			logger:    log,
		},
		status: StatusStopped,
	}
}

// SetStatusCallback 注入状态变更回调。
func (t *ICMPTunnel) SetStatusCallback(cb setStatusFunc) {
	t.onStatus = cb
}

// Type 返回隧道类型 "icmp"。
func (t *ICMPTunnel) Type() string { return "icmp" }

// Status 返回当前隧道状态,协程安全。
func (t *ICMPTunnel) Status() TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Info 返回隧道运行时信息快照,协程安全。
func (t *ICMPTunnel) Info() types.TunnelInfo {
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
func (t *ICMPTunnel) setStatus(s TunnelStatus) {
	t.mu.Lock()
	prev := t.status
	t.status = s
	cb := t.onStatus
	t.mu.Unlock()
	if cb != nil && prev != s {
		cb(t.base.id, s)
	}
}

// Start 启动 ICMP 隧道。
//
// 配置约定:
//   - config.LocalAddr: 客户端 TCP 监听地址(如 "127.0.0.1:8090")
//   - config.RemoteAddr: 远端 ICMP 对端 IP 地址(如 "127.0.0.1")
//   - config.Options["server"]: bool,是否启动服务端模式(监听 ICMP)
//   - config.Options["server_addr"]: string,服务端绑定的本机 IP
//   - config.Options["target"]: string,服务端转发到的真实目标(host:port)
//
// Linux 平台需 root/CAP_NET_RAW 权限;非 Linux 平台或无权限时返回错误。
// 重复 Start 返回错误。
func (t *ICMPTunnel) Start(config types.TunnelConfig) error {
	t.mu.Lock()
	if t.status != StatusStopped && t.status != StatusError {
		t.mu.Unlock()
		return errors.New("icmp_tunnel: already running")
	}
	t.status = StatusStarting
	t.base.localAddr = config.LocalAddr
	t.base.remoteAddr = config.RemoteAddr
	t.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.stopMu.Lock()
	t.stop = cancel
	t.stopMu.Unlock()

	// 可选启动服务端模式。
	if serverEnabled := boolOption(config.Options, "server"); serverEnabled {
		serverAddr, _ := config.Options["server_addr"].(string)
		target, _ := config.Options["target"].(string)
		if serverAddr == "" {
			serverAddr = "0.0.0.0"
		}
		pc, err := openICMPSocket(serverAddr)
		if err != nil {
			t.setStatus(StatusError)
			t.base.logger.Error("tunnel.icmp", "open icmp socket failed: "+err.Error())
			return fmt.Errorf("icmp_tunnel: %w", err)
		}
		t.mu.Lock()
		t.packetConn = pc
		t.mu.Unlock()
		go t.serveICMP(ctx, pc, target)
	}

	// 启动客户端 TCP 监听。
	ln, err := net.Listen("tcp", config.LocalAddr)
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.icmp", "listen failed: "+err.Error())
		return fmt.Errorf("icmp_tunnel: listen %s: %w", config.LocalAddr, err)
	}
	t.mu.Lock()
	t.listener = ln
	t.status = StatusRunning
	t.mu.Unlock()
	t.setStatus(StatusRunning)
	t.base.logger.Info("tunnel.icmp",
		fmt.Sprintf("ICMP 隧道客户端已启动,监听 %s,对端 %s", config.LocalAddr, config.RemoteAddr))

	go t.icmpAcceptLoop(ctx, ln, config)
	return nil
}

// icmpAcceptLoop 接受本地 TCP 连接,为每个连接启动转发 goroutine。
func (t *ICMPTunnel) icmpAcceptLoop(ctx context.Context, ln net.Listener, config types.TunnelConfig) {
	defer func() { _ = ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.icmp", "accept failed: "+err.Error())
			return
		}
		go t.handleICMPClient(ctx, conn, config)
	}
}

// handleICMPClient 处理一个本地连接:循环读取数据,通过 ICMP Echo
// Request 发送到对端,并等待 ICMP Echo Reply 响应写回本地连接。
// 发送失败时按指数退避重试。
func (t *ICMPTunnel) handleICMPClient(ctx context.Context, conn net.Conn, config types.TunnelConfig) {
	defer func() { _ = conn.Close() }()
	dstIP := net.ParseIP(config.RemoteAddr)
	if dstIP == nil {
		t.base.logger.Error("tunnel.icmp", "invalid remote IP: "+config.RemoteAddr)
		return
	}
	// 打开客户端 ICMP socket。
	pc, err := openICMPSocket("0.0.0.0")
	if err != nil {
		t.base.logger.Error("tunnel.icmp", "open client icmp socket failed: "+err.Error())
		return
	}
	defer func() { _ = pc.Close() }()

	ident := uint16(0xABCD)
	seq := uint16(1)
	backoff := icmpReconnectInitial
	buf := make([]byte, icmpMaxFrame)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			t.base.logger.Warn("tunnel.icmp", fmt.Sprintf("本地读取失败: %v", err))
			return
		}
		if n == 0 {
			continue
		}
		backoff = icmpReconnectInitial
		if err := sendICMPEcho(pc, dstIP, ident, seq, buf[:n]); err != nil {
			t.base.logger.Warn("tunnel.icmp", "send echo failed: "+err.Error())
			t.setStatus(StatusReconnecting)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < icmpReconnectMax {
					backoff *= 2
				}
			}
			continue
		}
		t.setStatus(StatusRunning)
		seq++
		// 等待 Echo Reply(可选,超时不视为错误)。
		_ = pc.SetReadDeadline(time.Now().Add(icmpReadTimeout))
		resp := make([]byte, icmpMaxFrame+28)
		_, _, rerr := pc.ReadFrom(resp)
		_ = pc.SetReadDeadline(time.Time{})
		if rerr == nil {
			payload := extractICMPPayload(resp)
			if len(payload) > 0 {
				if _, werr := conn.Write(payload); werr != nil {
					t.base.logger.Warn("tunnel.icmp", "write local conn failed: "+werr.Error())
					return
				}
			}
		}
	}
}

// serveICMP 服务端模式:循环读取 ICMP 包,解析 Echo Request,
// 提取载荷转发到真实目标,通过 Echo Reply 返回响应。
func (t *ICMPTunnel) serveICMP(ctx context.Context, pc net.PacketConn, defaultTarget string) {
	buf := make([]byte, icmpMaxFrame+28)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = pc.SetReadDeadline(time.Now().Add(icmpReadTimeout))
		n, src, err := pc.ReadFrom(buf)
		_ = pc.SetReadDeadline(time.Time{})
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			continue
		}
		if n < 8 {
			continue
		}
		// 仅处理 Echo Request。
		if buf[0] != icmpEchoType {
			continue
		}
		payload := buf[8:n]
		if len(payload) < 4 {
			continue
		}
		// 前 4 字节为 sessionID(binary)。
		sessionID := fmt.Sprintf("icmp-%x", binary.BigEndian.Uint32(payload[:4]))
		data := payload[4:]
		target := defaultTarget
		sess := t.getOrCreateICMPSession(sessionID, target)
		if sess == nil {
			continue
		}
		sess.mu.Lock()
		if len(data) > 0 {
			_, _ = sess.conn.Write(data)
		}
		_ = sess.conn.SetReadDeadline(time.Now().Add(icmpReadTimeout))
		respBuf := make([]byte, icmpMaxFrame)
		rn, _ := sess.conn.Read(respBuf)
		_ = sess.conn.SetReadDeadline(time.Time{})
		sess.mu.Unlock()
		// 构造 Echo Reply 返回。
		if rn > 0 {
			respPayload := make([]byte, 4+rn)
			binary.BigEndian.PutUint32(respPayload[:4], binary.BigEndian.Uint32(payload[:4]))
			copy(respPayload[4:], respBuf[:rn])
			dstIP := srcIP(src)
			if dstIP != nil {
				_ = sendICMPReply(pc, dstIP, binary.BigEndian.Uint16(buf[4:6]),
					binary.BigEndian.Uint16(buf[6:8]), respPayload)
			}
		}
	}
}

// getOrCreateICMPSession 按 sessionID 查找或建立到 target 的会话。
func (t *ICMPTunnel) getOrCreateICMPSession(sessionID, target string) *icmpSession {
	if v, ok := t.sessions.Load(sessionID); ok {
		return v.(*icmpSession)
	}
	if target == "" {
		t.base.logger.Warn("tunnel.icmp", "no target for new session")
		return nil
	}
	conn, err := net.DialTimeout("tcp", target, icmpReadTimeout)
	if err != nil {
		t.base.logger.Warn("tunnel.icmp", "dial target "+target+" failed: "+err.Error())
		return nil
	}
	sess := &icmpSession{conn: conn, created: time.Now()}
	actual, loaded := t.sessions.LoadOrStore(sessionID, sess)
	if loaded {
		_ = conn.Close()
		return actual.(*icmpSession)
	}
	return sess
}

// srcIP 从 net.Addr 提取 IP 地址。
func srcIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch v := addr.(type) {
	case *net.IPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

// Stop 停止 ICMP 隧道,关闭所有资源。
func (t *ICMPTunnel) Stop() error {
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
	if t.packetConn != nil {
		_ = t.packetConn.Close()
		t.packetConn = nil
	}
	t.status = StatusStopped
	t.mu.Unlock()
	t.sessions.Range(func(k, v interface{}) bool {
		_ = v.(*icmpSession).conn.Close()
		t.sessions.Delete(k)
		return true
	})
	t.setStatus(StatusStopped)
	t.base.logger.Info("tunnel.icmp", "ICMP 隧道已停止")
	return nil
}

// buildICMPPacket 构造一个 ICMP Echo 报文,载入 payload 到 data 字段。
// icmpType 取 icmpEchoType(8) 或 icmpEchoReplyType(0)。
// 返回完整的 ICMP 报文字节(不含 IP 头)。
func buildICMPPacket(icmpType byte, ident, seq uint16, payload []byte) []byte {
	buf := make([]byte, 8+len(payload))
	buf[0] = icmpType
	buf[1] = 0 // code
	// checksum 占位
	binary.BigEndian.PutUint16(buf[4:6], ident)
	binary.BigEndian.PutUint16(buf[6:8], seq)
	copy(buf[8:], payload)
	cs := icmpChecksum(buf)
	binary.BigEndian.PutUint16(buf[2:4], cs)
	return buf
}

// extractICMPPayload 从 ICMP 报文中提取 data 字段载荷。
// 入参为不含 IP 头的 ICMP 报文。
func extractICMPPayload(msg []byte) []byte {
	if len(msg) < 8 {
		return nil
	}
	return msg[8:]
}

// icmpChecksum 计算 ICMP 校验和(RFC 1071 算法)。
func icmpChecksum(data []byte) uint16 {
	sum := 0
	for i := 0; i+1 < len(data); i += 2 {
		sum += int(data[i])<<8 | int(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += int(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(^sum)
}

// 编译期保证 ICMPTunnel 实现 Tunnel 接口。
var _ Tunnel = (*ICMPTunnel)(nil)
