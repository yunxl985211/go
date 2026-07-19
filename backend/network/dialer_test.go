package network

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"shadowless/backend/logger"
)

// startTestServer 启动一个本地 TCP echo 服务器,返回其监听地址与停止函数。
// echo 服务器收到数据后原样写回。
func startTestServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	stopCh := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
			select {
			case <-stopCh:
				return
			default:
			}
		}
	}()
	stop := func() {
		close(stopCh)
		_ = ln.Close()
	}
	return ln.Addr().String(), stop
}

// TestDialerDirectLocalhost 验证 ProxyNone 直连模式可拨号到本地 echo 服务器。
func TestDialerDirectLocalhost(t *testing.T) {
	addr, stop := startTestServer(t)
	defer stop()

	d, err := NewDialer(DialerConfig{
		ProxyType: ProxyNone,
		Timeout:   2 * time.Second,
	}, logger.NewHub(0))
	if err != nil {
		t.Fatalf("NewDialer error: %v", err)
	}

	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello shadowless\n")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if string(buf) != string(payload) {
		t.Errorf("echo mismatch: got %q, want %q", buf, payload)
	}
}

// TestDialerContextCancellation 验证 ctx 取消时 DialContext 立即返回错误。
func TestDialerContextCancellation(t *testing.T) {
	// 使用一个黑洞地址(1.1.1.1:1 通常是不可达或被丢弃的)。
	// 用很短的 ctx 超时触发取消。
	d, err := NewDialer(DialerConfig{
		ProxyType: ProxyNone,
		Timeout:   30 * time.Second,
	}, logger.NewHub(0))
	if err != nil {
		t.Fatalf("NewDialer error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "10.255.255.1:80") // 不可达地址,确保 ctx 先触发
	if err == nil {
		t.Fatal("expected error from cancelled ctx, got nil")
	}
}

// TestDialerUnsupportedNetwork 验证非 tcp 网络类型在代理模式下被拒绝。
func TestDialerUnsupportedNetwork(t *testing.T) {
	// 直连模式下,我们委托给 net.Dialer,它支持 udp 等,这里仅验证 socks5/http 拒绝。
	hd, err := NewHTTPProxyDialer("http://127.0.0.1:8080", HTTPProxyAuth{}, 100*time.Millisecond, logger.NewHub(0))
	if err != nil {
		t.Fatalf("NewHTTPProxyDialer error: %v", err)
	}
	if _, err := hd.Dial("udp", "example.com:53"); err == nil {
		t.Error("expected error for udp over http proxy, got nil")
	} else if !strings.Contains(err.Error(), "unsupported network") {
		t.Errorf("expected unsupported network error, got %v", err)
	}

	sd := NewSOCKS5Dialer("127.0.0.1:1080", Socks5Auth{}, 100*time.Millisecond, logger.NewHub(0))
	if _, err := sd.Dial("udp", "example.com:53"); err == nil {
		t.Error("expected error for udp over socks5, got nil")
	} else if !strings.Contains(err.Error(), "unsupported network") {
		t.Errorf("expected unsupported network error, got %v", err)
	}
}

// TestDialerHTTPProxyInvalidURL 验证非法的 HTTP 代理 URL 返回错误。
func TestDialerHTTPProxyInvalidURL(t *testing.T) {
	cases := []string{
		"socks5://127.0.0.1:1080", // 错误的 scheme
		"http://",                 // 缺少 host
		"://invalid",
	}
	for _, c := range cases {
		_, err := NewHTTPProxyDialer(c, HTTPProxyAuth{}, time.Second, logger.NewHub(0))
		if err == nil {
			t.Errorf("NewHTTPProxyDialer(%q) expected error, got nil", c)
		}
	}
}

// TestDialerNewDialerValidation 验证 NewDialer 对代理配置的校验。
func TestDialerNewDialerValidation(t *testing.T) {
	// HTTP 代理缺少地址。
	_, err := NewDialer(DialerConfig{ProxyType: ProxyHTTP, Timeout: time.Second}, logger.NewHub(0))
	if err == nil {
		t.Error("expected error for HTTP proxy without ProxyAddr, got nil")
	}
	// SOCKS5 代理缺少地址。
	_, err = NewDialer(DialerConfig{ProxyType: ProxySOCKS5, Timeout: time.Second}, logger.NewHub(0))
	if err == nil {
		t.Error("expected error for SOCKS5 proxy without ProxyAddr, got nil")
	}
	// 未知代理类型。
	_, err = NewDialer(DialerConfig{ProxyType: ProxyType(99), Timeout: time.Second}, logger.NewHub(0))
	if err == nil {
		t.Error("expected error for unknown proxy type, got nil")
	}
}

// TestProxyTypeString 验证 ProxyType.String 输出。
func TestProxyTypeString(t *testing.T) {
	cases := []struct {
		pt   ProxyType
		want string
	}{
		{ProxyNone, "none"},
		{ProxyHTTP, "http"},
		{ProxySOCKS5, "socks5"},
		{ProxyType(99), "unknown"},
	}
	for _, c := range cases {
		if got := c.pt.String(); got != c.want {
			t.Errorf("ProxyType(%d).String() = %q, want %q", c.pt, got, c.want)
		}
	}
}

// TestHTTPClientNotNil 验证 HTTPClient 返回有效的 *http.Client。
func TestHTTPClientNotNil(t *testing.T) {
	d, err := NewDialer(DialerConfig{
		ProxyType: ProxyNone,
		Timeout:   2 * time.Second,
		KeepAlive: 30 * time.Second,
	}, logger.NewHub(0))
	if err != nil {
		t.Fatalf("NewDialer error: %v", err)
	}
	c := d.HTTPClient()
	if c == nil {
		t.Fatal("HTTPClient returned nil")
	}
	if c.Timeout != 2*time.Second {
		t.Errorf("client Timeout = %v, want 2s", c.Timeout)
	}
	if c.Transport == nil {
		t.Error("client Transport is nil")
	}
}
