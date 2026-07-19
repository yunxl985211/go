package network

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"shadowless/backend/logger"
)

// 默认拨号超时。
const defaultDialTimeout = 30 * time.Second

// ProxyType 描述代理协议类型。
type ProxyType int

const (
	// ProxyNone 直连,不使用代理。
	ProxyNone ProxyType = iota
	// ProxyHTTP 使用 HTTP CONNECT 代理。
	ProxyHTTP
	// ProxySOCKS5 使用 SOCKS5 代理。
	ProxySOCKS5
)

// String 返回 ProxyType 的可读名称。
func (p ProxyType) String() string {
	switch p {
	case ProxyNone:
		return "none"
	case ProxyHTTP:
		return "http"
	case ProxySOCKS5:
		return "socks5"
	default:
		return "unknown"
	}
}

// DialerConfig 是 Dialer 的配置参数,描述代理、超时、DNS、TLS 等行为。
type DialerConfig struct {
	// ProxyType 代理类型,默认 ProxyNone。
	ProxyType ProxyType
	// ProxyAddr 代理地址(host:port),ProxyType 非 None 时必填。
	ProxyAddr string
	// ProxyUsername 代理用户名,可选。
	ProxyUsername string
	// ProxyPassword 代理密码,可选。
	ProxyPassword string
	// Timeout 拨号超时,<=0 时使用 defaultDialTimeout。
	Timeout time.Duration
	// Resolver 自定义 DNS 解析器,为 nil 时使用系统 resolver。
	Resolver *Resolver
	// TLSEnabled 是否对拨号结果包装 TLS(用于 https/tls over tcp)。
	// 注意:仅对 Dial/DialContext 返回的 net.Conn 生效,不影响 HTTPClient。
	TLSEnabled bool
	// TLSConfig TLS 配置,为 nil 时使用默认配置(跳过证书校验由调用方决定)。
	TLSConfig *tls.Config
	// KeepAlive TCP Keep-Alive 周期,<=0 时禁用 Keep-Alive。
	KeepAlive time.Duration
}

// Dialer 是无影扫描器的高级拨号器,统一封装直连与代理拨号、自定义 DNS、
// TLS 包装与 Keep-Alive 行为,并集成 logger 输出。
//
// Dialer 在创建时根据 ProxyType 选择具体的底层拨号器(SOCKS5Dialer/HTTPProxyDialer),
// 自身不可变,可被并发安全调用。
type Dialer struct {
	// cfg 是创建时的配置快照。
	cfg DialerConfig
	// socks5 与 http 内部拨号器,ProxyType 决定使用哪个。
	socks5 *SOCKS5Dialer
	http   *HTTPProxyDialer
	// log 用于输出调试/错误日志。
	log *logger.Hub
	// dialer 是真正执行底层 TCP 拨号的函数(直连或经代理)。
	dialer func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDialer 根据 cfg 创建一个新的 Dialer。
// 内部会校验代理配置合法性;ProxyType 为 None 时使用直连;
// log 为 nil 时使用 logger.Default()。
func NewDialer(cfg DialerConfig, log *logger.Hub) (*Dialer, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultDialTimeout
	}
	if log == nil {
		log = logger.Default()
	}
	d := &Dialer{cfg: cfg, log: log}
	switch cfg.ProxyType {
	case ProxyNone:
		d.dialer = d.dialDirect
	case ProxyHTTP:
		if cfg.ProxyAddr == "" {
			return nil, errors.New("dialer: ProxyHTTP requires ProxyAddr")
		}
		proxyURL := buildProxyURL("http", cfg.ProxyAddr, cfg.ProxyUsername, cfg.ProxyPassword)
		hd, err := NewHTTPProxyDialer(proxyURL, HTTPProxyAuth{
			Username: cfg.ProxyUsername,
			Password: cfg.ProxyPassword,
		}, cfg.Timeout, log)
		if err != nil {
			return nil, fmt.Errorf("dialer: init http proxy: %w", err)
		}
		d.http = hd
		d.dialer = d.dialHTTPProxy
	case ProxySOCKS5:
		if cfg.ProxyAddr == "" {
			return nil, errors.New("dialer: ProxySOCKS5 requires ProxyAddr")
		}
		d.socks5 = NewSOCKS5Dialer(cfg.ProxyAddr, Socks5Auth{
			Username: cfg.ProxyUsername,
			Password: cfg.ProxyPassword,
		}, cfg.Timeout, log)
		d.dialer = d.dialSOCKS5
	default:
		return nil, fmt.Errorf("dialer: unknown proxy type %d", cfg.ProxyType)
	}
	return d, nil
}

// Dial 经直连或代理建立到 addr(host:port) 的连接。
// 等价于 DialContext(context.Background(), network, addr)。
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext 在 ctx 控制下经直连或代理建立到 addr 的连接。
// ctx 取消时会中断拨号(直连通过 dialer 框架感知;代理通过 deadline)。
// 若配置了 TLSEnabled,返回的连接已被 TLS 包装。
// 若配置了 KeepAlive,底层 TCP 连接会启用 Keep-Alive。
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// 解析 host/port,必要时通过自定义 Resolver 解析主机名。
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dialer: invalid addr %q: %w", addr, err)
	}
	resolvedAddr := addr
	if d.cfg.Resolver != nil && net.ParseIP(host) == nil {
		ips, err := d.cfg.Resolver.Lookup(host)
		if err != nil {
			d.log.Debug("network.dialer", fmt.Sprintf("resolve %s failed: %v, falling back to system resolver", host, err))
		} else if len(ips) > 0 {
			resolvedAddr = net.JoinHostPort(ips[0].String(), port)
		}
	}

	conn, err := d.dialer(ctx, network, resolvedAddr)
	if err != nil {
		return nil, err
	}
	// 应用 Keep-Alive(仅对 *net.TCPConn 有效)。
	if d.cfg.KeepAlive > 0 {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(d.cfg.KeepAlive)
		} else if d.cfg.ProxyType == ProxyNone {
			// 直连场景下底层应是 TCPConn,若不是则记录但不报错。
			d.log.Debug("network.dialer", "conn is not *net.TCPConn, skip keepalive")
		}
	}
	// 应用 TLS 包装。
	if d.cfg.TLSEnabled {
		tlsCfg := d.cfg.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{}
		}
		// 拷贝避免修改调用方配置,ServerName 默认为原始 host(若为 IP 则不设置)。
		cloned := tlsCfg.Clone()
		if cloned.ServerName == "" && net.ParseIP(host) == nil {
			cloned.ServerName = host
		}
		tlsConn := tls.Client(conn, cloned)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("dialer: tls handshake: %w", err)
		}
		return tlsConn, nil
	}
	return conn, nil
}

// HTTPClient 返回配置好代理与超时的 *http.Client。
// Transport 会将 DialContext 委托给本 Dialer,因此代理/DNS/Keep-Alive 配置均生效。
// 当 ProxyType 为 None 时,Transport 仍走本 Dialer 的直连逻辑。
// 返回的 Client 自带 Timeout(等于 Dialer 配置的 Timeout),覆盖单次请求全周期。
func (d *Dialer) HTTPClient() *http.Client {
	idleTimeout := 90 * time.Second
	if d.cfg.KeepAlive > 0 {
		idleTimeout = d.cfg.KeepAlive * 2
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		// 关闭默认的代理探测(由本 Dialer 处理代理)。
		Proxy:                 nil,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   d.cfg.Timeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: d.cfg.Timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   d.cfg.Timeout,
	}
}

// dialDirect 直连模式拨号。
func (d *Dialer) dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	var dialer net.Dialer
	dialer.Timeout = d.cfg.Timeout
	if d.cfg.KeepAlive > 0 {
		dialer.KeepAlive = d.cfg.KeepAlive
	}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("dialer: direct dial %s: %w", addr, err)
	}
	return conn, nil
}

// dialHTTPProxy 经 HTTP 代理拨号。
func (d *Dialer) dialHTTPProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.http.Dial(network, addr)
		ch <- result{c, err}
	}()
	select {
	case <-ctx.Done():
		// 等待 goroutine 完成以避免泄漏,但 conn 不返回。
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("dialer: http proxy dial %s: %w", addr, r.err)
		}
		return r.conn, nil
	}
}

// dialSOCKS5 经 SOCKS5 代理拨号。
func (d *Dialer) dialSOCKS5(ctx context.Context, network, addr string) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.socks5.Dial(network, addr)
		ch <- result{c, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("dialer: socks5 dial %s: %w", addr, r.err)
		}
		return r.conn, nil
	}
}

// buildProxyURL 根据 scheme/host/user/pass 构造代理 URL 字符串。
// user/pass 为空时不嵌入凭据。
func buildProxyURL(scheme, addr, user, pass string) string {
	if user == "" && pass == "" {
		return scheme + "://" + addr
	}
	u := &url.URL{
		Scheme: scheme,
		Host:   addr,
	}
	if user != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u.String()
}
