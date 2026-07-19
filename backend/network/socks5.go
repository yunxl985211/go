package network

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"shadowless/backend/logger"
)

// SOCKS5 协议常量。
const (
	socks5Version        = 0x05 // SOCKS 协议版本
	socks5AuthNone       = 0x00 // 无需认证
	socks5AuthUser       = 0x02 // 用户名/密码认证
	socks5AuthNoneAccept = 0xFF // 服务器拒绝无认证

	socks5CmdConnect = 0x01 // CONNECT 命令

	socks5AtypIPv4   = 0x01 // 地址类型:IPv4
	socks5AtypDomain = 0x03 // 地址类型:域名
	socks5AtypIPv6   = 0x04 // 地址类型:IPv6

	socks5RepSuccess = 0x00 // 成功
)

// SOCKS5Dialer 通过 SOCKS5 代理建立 TCP 连接。
//
// 协议实现遵循 RFC 1928 与 RFC 1929,支持:
//   - 无认证 (0x00)
//   - 用户名/密码认证 (0x02)
//   - CONNECT 命令,目标地址可为 IPv4/IPv6/域名
//
// SOCKS5Dialer 不可变,可被并发安全调用。
type SOCKS5Dialer struct {
	// proxyAddr 是 SOCKS5 代理监听地址(host:port)。
	proxyAddr string
	// auth 是可选的认证信息,Username/Password 均非空时启用用户名密码认证。
	auth Socks5Auth
	// timeout 拨号与握手超时时间,<=0 时不设超时。
	timeout time.Duration
	// log 用于输出调试/错误日志,为 nil 时使用 logger.Default()。
	log *logger.Hub
}

// Socks5Auth 描述 SOCKS5 用户名/密码认证凭据。
type Socks5Auth struct {
	// Username 用户名(RFC 1929 限 1-255 字节)。
	Username string
	// Password 密码(RFC 1929 限 1-255 字节)。
	Password string
}

// NewSOCKS5Dialer 创建一个新的 SOCKS5 拨号器。
// proxyAddr 形如 "127.0.0.1:1080";auth 为零值时使用无认证模式;
// timeout <=0 时默认 30 秒;log 为 nil 时使用 logger.Default()。
func NewSOCKS5Dialer(proxyAddr string, auth Socks5Auth, timeout time.Duration, log *logger.Hub) *SOCKS5Dialer {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if log == nil {
		log = logger.Default()
	}
	return &SOCKS5Dialer{
		proxyAddr: proxyAddr,
		auth:      auth,
		timeout:   timeout,
		log:       log,
	}
}

// Dial 经 SOCKS5 代理建立到 addr(host:port) 的 TCP 连接。
// network 仅支持 "tcp" / "tcp4" / "tcp6",其他返回错误。
// 握手包含:版本协商 → (可选)认证 → CONNECT 请求 → 等待响应。
func (d *SOCKS5Dialer) Dial(network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("socks5: unsupported network %q", network)
	}
	conn, err := net.DialTimeout("tcp", d.proxyAddr, d.timeout)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", d.proxyAddr, err)
	}
	if d.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(d.timeout))
	}
	if err := d.handshake(conn, addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// 握手成功后清除 deadline,后续读写由调用方控制。
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// handshake 完成 SOCKS5 完整握手流程。
func (d *SOCKS5Dialer) handshake(conn net.Conn, addr string) error {
	if err := d.negotiateAuth(conn); err != nil {
		return err
	}
	if err := d.requestConnect(conn, addr); err != nil {
		return err
	}
	return nil
}

// negotiateAuth 与代理协商认证方式。
func (d *SOCKS5Dialer) negotiateAuth(conn net.Conn) error {
	hasAuth := d.auth.Username != "" || d.auth.Password != ""
	methods := []byte{socks5AuthNone}
	if hasAuth {
		methods = append(methods, socks5AuthUser)
	}
	// 客户端问候: VER NMETHODS METHODS...
	req := []byte{socks5Version, byte(len(methods))}
	req = append(req, methods...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write greeting: %w", err)
	}
	// 服务器响应: VER METHOD
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5: read greeting response: %w", err)
	}
	if resp[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected version %d in greeting response", resp[0])
	}
	switch resp[1] {
	case socks5AuthNone:
		if hasAuth {
			d.log.Debug("network.socks5", fmt.Sprintf("proxy %s allowed no-auth despite credentials", d.proxyAddr))
		}
		return nil
	case socks5AuthUser:
		if !hasAuth {
			return errors.New("socks5: server requires user/pass auth but no credentials provided")
		}
		return d.doUserPassAuth(conn)
	case socks5AuthNoneAccept:
		return errors.New("socks5: server rejected all offered auth methods")
	default:
		return fmt.Errorf("socks5: server selected unsupported auth method %d", resp[1])
	}
}

// doUserPassAuth 执行 RFC 1929 用户名/密码子协商。
func (d *SOCKS5Dialer) doUserPassAuth(conn net.Conn) error {
	u := []byte(d.auth.Username)
	p := []byte(d.auth.Password)
	if len(u) > 255 || len(p) > 255 {
		return errors.New("socks5: username/password too long (max 255 bytes each)")
	}
	if len(u) == 0 {
		u = []byte{0}
	}
	if len(p) == 0 {
		p = []byte{0}
	}
	req := []byte{0x01, byte(len(u))}
	req = append(req, u...)
	req = append(req, byte(len(p)))
	req = append(req, p...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write userpass: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5: read userpass response: %w", err)
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("socks5: unexpected userpass version %d", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: auth failed (status=%d)", resp[1])
	}
	return nil
}

// requestConnect 发送 CONNECT 请求并解析响应。
func (d *SOCKS5Dialer) requestConnect(conn net.Conn, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("socks5: invalid addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("socks5: invalid port %q", portStr)
	}
	req := []byte{socks5Version, socks5CmdConnect, 0x00 /* RSV */}
	atyp, addrBytes, err := encodeSOCKS5Addr(host)
	if err != nil {
		return fmt.Errorf("socks5: encode addr: %w", err)
	}
	req = append(req, atyp)
	req = append(req, addrBytes...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write connect request: %w", err)
	}
	// 响应: VER REP RSV ATYP BND.ADDR BND.PORT
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("socks5: read connect response: %w", err)
	}
	if header[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected version %d in connect response", header[0])
	}
	if header[1] != socks5RepSuccess {
		return fmt.Errorf("socks5: connect failed: %s", socks5RepText(header[1]))
	}
	// 跳过 BND.ADDR 与 BND.PORT。
	var skip int
	switch header[3] {
	case socks5AtypIPv4:
		skip = 4
	case socks5AtypIPv6:
		skip = 16
	case socks5AtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return fmt.Errorf("socks5: read bnd addr len: %w", err)
		}
		skip = int(lenBuf[0])
	default:
		return fmt.Errorf("socks5: unknown atyp %d in connect response", header[3])
	}
	rest := make([]byte, skip+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return fmt.Errorf("socks5: read bnd addr/port: %w", err)
	}
	return nil
}

// encodeSOCKS5Addr 将 host 编码为 SOCKS5 ATYP + ADDR 字节序列。
// IPv4 -> 0x01 + 4 字节;IPv6 -> 0x04 + 16 字节;其他视为域名 -> 0x03 + len + 字节。
func encodeSOCKS5Addr(host string) (byte, []byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return socks5AtypIPv4, v4, nil
		}
		return socks5AtypIPv6, ip.To16(), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return 0, nil, fmt.Errorf("invalid domain length %d", len(host))
	}
	buf := make([]byte, 0, len(host)+1)
	buf = append(buf, byte(len(host)))
	buf = append(buf, host...)
	return socks5AtypDomain, buf, nil
}

// socks5RepText 将 SOCKS5 REP 字段映射为可读字符串。
func socks5RepText(rep byte) string {
	switch rep {
	case 0x00:
		return "succeeded"
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown error %d", rep)
	}
}
