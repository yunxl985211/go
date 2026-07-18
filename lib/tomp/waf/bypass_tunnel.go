// Package waf 实现 WAF 绕过核心功能。
//
// 本文件 bypass_tunnel.go 实现绕过隧道模块，支持 HTTP 代理、Socks5 代理、
// VPN 隧道多种模式，用于在 WAF 拦截时切换出口 IP 或链路。
package waf

// TunnelMode 表示绕过隧道模式。
type TunnelMode int

const (
	// TunnelHTTP 表示 HTTP 代理模式。
	TunnelHTTP TunnelMode = iota
	// TunnelSocks5 表示 Socks5 代理模式。
	TunnelSocks5
	// TunnelVPN 表示 VPN 隧道模式。
	TunnelVPN
)

// BypassTunnel 是绕过隧道模块，按指定模式将请求通过代理或隧道转发。
type BypassTunnel struct {
	// mode 表示当前隧道模式。
	mode TunnelMode
	// proxies 表示可用的代理地址列表。
	proxies []string
	// currentIndex 表示当前使用的代理索引（用于轮换）。
	currentIndex int
}

// NewBypassTunnel 创建并返回一个新的绕过隧道模块实例。
func NewBypassTunnel(mode TunnelMode, proxies []string) *BypassTunnel {
	return &BypassTunnel{
		mode:    mode,
		proxies: proxies,
	}
}

// Forward 按当前隧道模式将请求数据转发，返回响应数据。
func (t *BypassTunnel) Forward(request []byte) ([]byte, error) {
	// 骨架实现：直接返回原请求作为响应。
	return request, nil
}

// RotateIP 轮换到下一个可用代理，返回新的代理地址。
func (t *BypassTunnel) RotateIP() string {
	if len(t.proxies) == 0 {
		return ""
	}
	t.currentIndex = (t.currentIndex + 1) % len(t.proxies)
	return t.proxies[t.currentIndex]
}
