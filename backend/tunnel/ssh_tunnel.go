// ssh_tunnel.go 实现基于 SSH 动态端口转发的隧道,在本地启动 SOCKS5
// 监听,通过 SSH 通道将 SOCKS5 请求转发到远程 SSH 服务器,再由 SSH 服务器
// 代为连接真实目标,实现 SOCKS5 over SSH 的动态端口转发。
//
// 依赖 golang.org/x/crypto/ssh。
package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// SSH 隧道默认参数。
const (
	// sshDialTimeout SSH 拨号超时。
	sshDialTimeout = 15 * time.Second
	// sshReconnectInitial 自动重连初始退避。
	sshReconnectInitial = 1 * time.Second
	// sshReconnectMax 自动重连最大退避。
	sshReconnectMax = 60 * time.Second
	// sshHandshakeTimeout SOCKS5 握手超时。
	sshHandshakeTimeout = 10 * time.Second
)

// SOCKS5 协议常量,与 network/socks5.go 中的常量保持一致语义。
const (
	socks5Version          = 0x05
	socks5AuthNone         = 0x00
	socks5CmdConnect       = 0x01
	socks5AtypIPv4         = 0x01
	socks5AtypDomain       = 0x03
	socks5AtypIPv6         = 0x04
	socks5RepSuccess       = 0x00
	socks5RepHostUnreachable = 0x04
	socks5RepConnRefused   = 0x05
	socks5RepGeneralFailure = 0x01
)

// SSHTunnel 通过 SSH 动态端口转发(SOCKS5 over SSH)实现隧道。
//
// 在 LocalAddr 启动本地 SOCKS5 监听,接受 SOCKS5 客户端连接后,
// 通过 SSH 通道向 RemoteAddr(SSH 服务器)发起 direct-tcpip 请求,
// 由 SSH 服务器代为连接真实目标,完成 SOCKS5 到 SSH 的桥接。
type SSHTunnel struct {
	base tunnelBase

	mu sync.Mutex
	// status 当前隧道状态。
	status TunnelStatus
	// listener SOCKS5 本地监听器。
	listener net.Listener
	// sshClient 当前 SSH 客户端连接,受 sshMu 保护。
	sshClient *ssh.Client
	sshMu     sync.Mutex
	// stop 取消函数。
	stop context.CancelFunc
	stopMu sync.Mutex
	// onStatus 状态变更回调。
	onStatus setStatusFunc
	// sshConfig SSH 客户端配置(构造时确定)。
	sshConfig *ssh.ClientConfig
	// remoteAddr SSH 服务器地址。
	remoteAddr string
}

// NewSSHTunnel 创建一个新的 SSH 隧道实例。
// id 为隧道唯一标识;log 为 nil 时使用 logger.Default()。
func NewSSHTunnel(id string, log *logger.Hub) *SSHTunnel {
	if log == nil {
		log = logger.Default()
	}
	return &SSHTunnel{
		base: tunnelBase{
			id:        id,
			tunType:   "ssh",
			createdAt: time.Now().Unix(),
			logger:    log,
		},
		status: StatusStopped,
	}
}

// SetStatusCallback 注入状态变更回调。
func (t *SSHTunnel) SetStatusCallback(cb setStatusFunc) {
	t.onStatus = cb
}

// Type 返回隧道类型 "ssh"。
func (t *SSHTunnel) Type() string { return "ssh" }

// Status 返回当前隧道状态,协程安全。
func (t *SSHTunnel) Status() TunnelStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.status
}

// Info 返回隧道运行时信息快照,协程安全。
func (t *SSHTunnel) Info() types.TunnelInfo {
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
func (t *SSHTunnel) setStatus(s TunnelStatus) {
	t.mu.Lock()
	prev := t.status
	t.status = s
	cb := t.onStatus
	t.mu.Unlock()
	if cb != nil && prev != s {
		cb(t.base.id, s)
	}
}

// Start 启动 SSH 隧道。
//
// 配置约定:
//   - config.LocalAddr: 本地 SOCKS5 监听地址(如 "127.0.0.1:1080")
//   - config.RemoteAddr: SSH 服务器地址(host:port,如 "127.0.0.1:22")
//   - config.Auth: SSH 用户名与密码,形如 "user:password"
//   - config.Options["user"]: SSH 用户名(覆盖 Auth 中的 user)
//   - config.Options["password"]: SSH 密码(覆盖 Auth 中的 password)
//   - config.Options["private_key"]: PEM 格式私钥内容(string)
//   - config.Options["host_key_callback"]: 字符串 "insecure" 表示跳过 host key 校验
//
// Start 会先尝试连接 SSH 服务器,成功后启动本地 SOCKS5 监听。
// 重复 Start 返回错误。
func (t *SSHTunnel) Start(config types.TunnelConfig) error {
	t.mu.Lock()
	if t.status != StatusStopped && t.status != StatusError {
		t.mu.Unlock()
		return errors.New("ssh_tunnel: already running")
	}
	t.status = StatusStarting
	t.base.localAddr = config.LocalAddr
	t.base.remoteAddr = config.RemoteAddr
	t.remoteAddr = config.RemoteAddr
	t.mu.Unlock()

	cfg, err := buildSSHClientConfig(config)
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.ssh", "build ssh config failed: "+err.Error())
		return fmt.Errorf("ssh_tunnel: %w", err)
	}
	t.sshConfig = cfg

	// 首次连接 SSH 服务器,验证凭据。
	client, err := t.dialSSH()
	if err != nil {
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.ssh", "ssh dial failed: "+err.Error())
		return fmt.Errorf("ssh_tunnel: %w", err)
	}
	t.setSSHClient(client)

	ctx, cancel := context.WithCancel(context.Background())
	t.stopMu.Lock()
	t.stop = cancel
	t.stopMu.Unlock()

	ln, err := net.Listen("tcp", config.LocalAddr)
	if err != nil {
		_ = client.Close()
		t.setStatus(StatusError)
		t.base.logger.Error("tunnel.ssh", "listen failed: "+err.Error())
		return fmt.Errorf("ssh_tunnel: listen %s: %w", config.LocalAddr, err)
	}
	t.mu.Lock()
	t.listener = ln
	t.status = StatusRunning
	t.mu.Unlock()
	t.setStatus(StatusRunning)
	t.base.logger.Info("tunnel.ssh",
		fmt.Sprintf("SSH 隧道已启动,SOCKS5 监听 %s,SSH 服务器 %s", config.LocalAddr, config.RemoteAddr))

	go t.sshAcceptLoop(ctx, ln)
	// 启动自动重连监控 goroutine。
	go t.reconnectLoop(ctx)
	return nil
}

// dialSSH 使用当前 sshConfig 拨号到 SSH 服务器。
func (t *SSHTunnel) dialSSH() (*ssh.Client, error) {
	return ssh.Dial("tcp", t.remoteAddr, t.sshConfig)
}

// setSSHClient 原子更新 SSH 客户端引用,旧连接被关闭。
func (t *SSHTunnel) setSSHClient(c *ssh.Client) {
	t.sshMu.Lock()
	prev := t.sshClient
	t.sshClient = c
	t.sshMu.Unlock()
	if prev != nil && prev != c {
		_ = prev.Close()
	}
}

// getSSHClient 获取当前 SSH 客户端,若不可用则返回 nil。
func (t *SSHTunnel) getSSHClient() *ssh.Client {
	t.sshMu.Lock()
	defer t.sshMu.Unlock()
	return t.sshClient
}

// reconnectLoop 周期性检查 SSH 连接,断开时按指数退避重连。
func (t *SSHTunnel) reconnectLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	backoff := sshReconnectInitial
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		client := t.getSSHClient()
		if client != nil {
			// 简单健康检查:发起一个空闲会话并立即关闭。
			sess, err := client.NewSession()
			if err == nil {
				_ = sess.Close()
				backoff = sshReconnectInitial
				continue
			}
			// 连接异常,准备重连。
			t.base.logger.Warn("tunnel.ssh", "ssh health check failed, reconnecting: "+err.Error())
			t.setSSHClient(nil)
			t.setStatus(StatusReconnecting)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		newClient, err := t.dialSSH()
		if err != nil {
			t.base.logger.Warn("tunnel.ssh", "reconnect failed: "+err.Error())
			if backoff < sshReconnectMax {
				backoff *= 2
			}
			continue
		}
		t.setSSHClient(newClient)
		t.setStatus(StatusRunning)
		t.base.logger.Info("tunnel.ssh", "SSH 重连成功")
		backoff = sshReconnectInitial
	}
}

// sshAcceptLoop 接受 SOCKS5 客户端连接,为每个连接启动处理 goroutine。
func (t *SSHTunnel) sshAcceptLoop(ctx context.Context, ln net.Listener) {
	defer func() { _ = ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			t.base.logger.Warn("tunnel.ssh", "accept failed: "+err.Error())
			return
		}
		go t.handleSOCKS5(ctx, conn)
	}
}

// handleSOCKS5 处理一个 SOCKS5 客户端连接:握手、解析目标、通过 SSH
// 通道连接目标、双向转发。
func (t *SSHTunnel) handleSOCKS5(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(sshHandshakeTimeout))
	targetHost, targetPort, err := socks5Handshake(conn)
	if err != nil {
		t.base.logger.Warn("tunnel.ssh", "socks5 handshake failed: "+err.Error())
		return
	}
	_ = conn.SetDeadline(time.Time{})
	client := t.getSSHClient()
	if client == nil {
		_ = socks5Reply(conn, socks5RepGeneralFailure)
		return
	}
	// 通过 SSH direct-tcpip 连接目标。
	sshConn, err := client.Dial("tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort))))
	if err != nil {
		t.base.logger.Warn("tunnel.ssh", "ssh dial target failed: "+err.Error())
		_ = socks5Reply(conn, socks5RepHostUnreachable)
		return
	}
	defer func() { _ = sshConn.Close() }()
	if err := socks5Reply(conn, socks5RepSuccess); err != nil {
		return
	}
	// 双向转发。
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(sshConn, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, sshConn)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Stop 停止 SSH 隧道,关闭 SOCKS5 监听与 SSH 客户端。
func (t *SSHTunnel) Stop() error {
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
	t.status = StatusStopped
	t.mu.Unlock()
	if c := t.getSSHClient(); c != nil {
		_ = c.Close()
		t.setSSHClient(nil)
	}
	t.setStatus(StatusStopped)
	t.base.logger.Info("tunnel.ssh", "SSH 隧道已停止")
	return nil
}

// buildSSHClientConfig 根据 TunnelConfig 构造 ssh.ClientConfig。
// 优先使用私钥认证(Options["private_key"]);否则使用密码认证(config.Auth)。
func buildSSHClientConfig(config types.TunnelConfig) (*ssh.ClientConfig, error) {
	cfg := &ssh.ClientConfig{
		Timeout: sshDialTimeout,
	}
	// 主机密钥校验:默认 insecure(隧道场景)。
	if v, _ := config.Options["host_key_callback"].(string); v == "insecure" || v == "" {
		cfg.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	}
	// 用户名: Options["user"] > config.Auth(user:pass) > "root"。
	user := ""
	if u, ok := config.Options["user"].(string); ok && u != "" {
		user = u
	} else if config.Auth != "" {
		if idx := strings.Index(config.Auth, ":"); idx > 0 {
			user = config.Auth[:idx]
		} else {
			user = config.Auth
		}
	}
	if user == "" {
		user = "root"
	}
	cfg.User = user
	// 认证方式: 优先私钥,其次密码。
	if keyContent, ok := config.Options["private_key"].(string); ok && keyContent != "" {
		signer, err := ssh.ParsePrivateKey([]byte(keyContent))
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else if password, ok := config.Options["password"].(string); ok && password != "" {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(password)}
	} else if config.Auth != "" {
		// 从 "user:pass" 提取密码。
		if idx := strings.Index(config.Auth, ":"); idx > 0 && idx < len(config.Auth)-1 {
			cfg.Auth = []ssh.AuthMethod{ssh.Password(config.Auth[idx+1:])}
		} else {
			return nil, errors.New("ssh_tunnel: invalid auth format, expected 'user:password'")
		}
	} else {
		return nil, errors.New("ssh_tunnel: no auth method provided")
	}
	return cfg, nil
}

// socks5Handshake 完成 SOCKS5 服务端握手:版本协商 + CONNECT 请求解析,
// 返回目标 host 与 port。
func socks5Handshake(conn net.Conn) (string, uint16, error) {
	// 客户端问候: VER NMETHODS METHODS...
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", 0, fmt.Errorf("read greeting: %w", err)
	}
	if header[0] != socks5Version {
		return "", 0, fmt.Errorf("unexpected socks version %d", header[0])
	}
	nmethods := int(header[1])
	if nmethods == 0 {
		return "", 0, errors.New("no auth methods")
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", 0, fmt.Errorf("read methods: %w", err)
	}
	// 响应: 选择无认证。
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return "", 0, fmt.Errorf("write method select: %w", err)
	}
	// 读取 CONNECT 请求: VER CMD RSV ATYP ADDR PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", 0, fmt.Errorf("read connect request: %w", err)
	}
	if req[0] != socks5Version {
		return "", 0, fmt.Errorf("unexpected version in connect: %d", req[0])
	}
	if req[1] != socks5CmdConnect {
		return "", 0, fmt.Errorf("unsupported cmd %d (only CONNECT)", req[1])
	}
	var host string
	switch req[3] {
	case socks5AtypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", 0, fmt.Errorf("read ipv4: %w", err)
		}
		host = net.IP(buf).String()
	case socks5AtypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", 0, fmt.Errorf("read ipv6: %w", err)
		}
		host = net.IP(buf).String()
	case socks5AtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", 0, fmt.Errorf("read domain len: %w", err)
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, domain); err != nil {
			return "", 0, fmt.Errorf("read domain: %w", err)
		}
		host = string(domain)
	default:
		return "", 0, fmt.Errorf("unsupported atyp %d", req[3])
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", 0, fmt.Errorf("read port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf)
	return host, port, nil
}

// socks5Reply 向客户端发送 SOCKS5 CONNECT 响应(rep 为结果码)。
func socks5Reply(conn net.Conn, rep byte) error {
	// VER REP RSV ATYP BND.ADDR(4) BND.PORT(2)
	resp := []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := conn.Write(resp)
	return err
}

// 编译期保证 SSHTunnel 实现 Tunnel 接口。
var _ Tunnel = (*SSHTunnel)(nil)
