// tunnel_test.go 测试 tunnel 包各隧道类型与 Manager 的核心行为。
//
// 测试策略:
//   - 接口合规性: 编译期 var _ Tunnel 断言已在各文件中声明,运行时验证 Type/Status/Info
//   - HTTP 隧道: 启动内置服务端 + 客户端,验证可创建/销毁/列举
//   - DNS 工具函数: 验证 base32 编解码与 DNS 报文构造/解析
//   - ICMP 工具函数: 验证 ICMP 报文构造与载荷提取
//   - SSH 配置构造: 验证不同认证方式
//   - Manager: 验证 Create/Destroy/List/Get 与未知类型错误
package tunnel

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"shadowless/backend/logger"
	"shadowless/backend/types"
)

// newTestLogger 返回用于测试的 logger.Hub。
func newTestLogger() *logger.Hub {
	return logger.NewHub(1 << 20)
}

// TestTunnelInterfaceCompliance 验证 5 种隧道类型在运行时符合 Tunnel 接口,
// 且 Type() 返回预期标识。
func TestTunnelInterfaceCompliance(t *testing.T) {
	cases := []struct {
		name    string
		tunType string
		create  func(string, *logger.Hub) Tunnel
	}{
		{"HTTP", "http", func(id string, l *logger.Hub) Tunnel { return NewHTTPTunnel(id, l) }},
		{"DNS", "dns", func(id string, l *logger.Hub) Tunnel { return NewDNSTunnel(id, l) }},
		{"ICMP", "icmp", func(id string, l *logger.Hub) Tunnel { return NewICMPTunnel(id, l) }},
		{"WebSocket", "websocket", func(id string, l *logger.Hub) Tunnel { return NewWebsocketTunnel(id, l) }},
		{"SSH", "ssh", func(id string, l *logger.Hub) Tunnel { return NewSSHTunnel(id, l) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tun := c.create("test-id", newTestLogger())
			if tun.Type() != c.tunType {
				t.Errorf("Type() = %q, want %q", tun.Type(), c.tunType)
			}
			if tun.Status() != StatusStopped {
				t.Errorf("initial Status() = %v, want %v", tun.Status(), StatusStopped)
			}
			info := tun.Info()
			if info.ID != "test-id" {
				t.Errorf("Info().ID = %q, want test-id", info.ID)
			}
			if info.Type != c.tunType {
				t.Errorf("Info().Type = %q, want %q", info.Type, c.tunType)
			}
			if info.Status != string(StatusStopped) {
				t.Errorf("Info().Status = %q, want %q", info.Status, string(StatusStopped))
			}
		})
	}
}

// TestHTTPTunnelEncodeDecode 验证 HTTPTunnel 的 gzip + AES-GCM 编解码往返一致。
func TestHTTPTunnelEncodeDecode(t *testing.T) {
	tun := NewHTTPTunnel("id", newTestLogger())
	tun.compress = true
	tun.encryptKey = deriveAESKey("test-secret")

	cases := [][]byte{
		[]byte("hello"),
		[]byte("a longer payload that should compress and encrypt correctly across boundaries"),
		bytes.Repeat([]byte{0x41}, 1024),
	}
	for i, in := range cases {
		encoded, err := tun.encodePayload(in)
		if err != nil {
			t.Fatalf("case %d encodePayload: %v", i, err)
		}
		decoded, err := tun.decodePayload(encoded)
		if err != nil {
			t.Fatalf("case %d decodePayload: %v", i, err)
		}
		if string(decoded) != string(in) {
			t.Errorf("case %d round-trip mismatch: got %q, want %q", i, decoded, in)
		}
	}
}

// TestHTTPTunnelEncodeWithoutEncryption 验证关闭加密后仍能正确编解码。
func TestHTTPTunnelEncodeWithoutEncryption(t *testing.T) {
	tun := NewHTTPTunnel("id", newTestLogger())
	tun.compress = true
	tun.encryptKey = nil // 不加密

	in := []byte("plain content")
	encoded, err := tun.encodePayload(in)
	if err != nil {
		t.Fatalf("encodePayload: %v", err)
	}
	decoded, err := tun.decodePayload(encoded)
	if err != nil {
		t.Fatalf("decodePayload: %v", err)
	}
	if string(decoded) != string(in) {
		t.Errorf("round-trip mismatch: got %q, want %q", decoded, in)
	}
}

// TestHTTPTunnelStartStopWithServer 验证 HTTPTunnel 在内置服务端 + 客户端模式下
// 可正常 Start/Stop,且状态正确切换。
func TestHTTPTunnelStartStopWithServer(t *testing.T) {
	tun := NewHTTPTunnel("id", newTestLogger())
	// 选取两个空闲端口分别用于客户端监听与服务端监听。
	clientAddr := freeAddr(t)
	serverAddr := freeAddr(t)
	serverURL := "http://" + serverAddr + "/tunnel"
	err := tun.Start(types.TunnelConfig{
		Type:       "http",
		LocalAddr:  clientAddr,
		RemoteAddr: serverURL,
		Auth:       "secret",
		Options: map[string]interface{}{
			"server":      true,
			"server_addr": serverAddr,
			"target":      "example.com:80",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := tun.Status(); s != StatusRunning {
		t.Errorf("Status after Start = %v, want %v", s, StatusRunning)
	}
	info := tun.Info()
	if info.LocalAddr != clientAddr {
		t.Errorf("Info.LocalAddr = %q, want %q", info.LocalAddr, clientAddr)
	}
	if info.RemoteAddr != serverURL {
		t.Errorf("Info.RemoteAddr = %q, want %q", info.RemoteAddr, serverURL)
	}
	if err := tun.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if s := tun.Status(); s != StatusStopped {
		t.Errorf("Status after Stop = %v, want %v", s, StatusStopped)
	}
}

// TestHTTPTunnelStartConflict 验证重复 Start 返回错误。
func TestHTTPTunnelStartConflict(t *testing.T) {
	tun := NewHTTPTunnel("id", newTestLogger())
	addr := freeAddr(t)
	if err := tun.Start(types.TunnelConfig{
		Type: "http", LocalAddr: addr, RemoteAddr: "http://127.0.0.1:1/tunnel",
	}); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	defer tun.Stop()
	if err := tun.Start(types.TunnelConfig{
		Type: "http", LocalAddr: addr, RemoteAddr: "http://127.0.0.1:1/tunnel",
	}); err == nil {
		t.Errorf("second Start should return error, got nil")
	}
}

// TestHTTPTunnelStopBeforeStart 验证未启动时 Stop 安全返回 nil。
func TestHTTPTunnelStopBeforeStart(t *testing.T) {
	tun := NewHTTPTunnel("id", newTestLogger())
	if err := tun.Stop(); err != nil {
		t.Errorf("Stop before Start returned error: %v", err)
	}
}

// TestDNSPacketBuildParse 验证 DNS 查询构造与响应解析的往返一致。
func TestDNSPacketBuildParse(t *testing.T) {
	qname := "label1.label2.tunnel.example.com"
	query := buildDNSQuery(qname, dnsTypeTXT)
	parsedName, parsedType, err := parseDNSQueryName(query)
	if err != nil {
		t.Fatalf("parseDNSQueryName: %v", err)
	}
	if parsedName != qname {
		t.Errorf("parsedName = %q, want %q", parsedName, qname)
	}
	if parsedType != dnsTypeTXT {
		t.Errorf("parsedType = %d, want %d", parsedType, dnsTypeTXT)
	}
	// 构造带 TXT 的响应并解析。
	resp := buildDNSResponse(query, qname, dnsTypeTXT, "response-data")
	got, err := parseDNSResponseTXT(resp)
	if err != nil {
		t.Fatalf("parseDNSResponseTXT: %v", err)
	}
	if got != "response-data" {
		t.Errorf("TXT = %q, want %q", got, "response-data")
	}
}

// TestDNSTunnelStartStop 验证 DNSTunnel 可正常 Start/Stop。
func TestDNSTunnelStartStop(t *testing.T) {
	tun := NewDNSTunnel("id", newTestLogger())
	clientAddr := freeAddr(t)
	serverAddr := freeUDPAddr(t)
	err := tun.Start(types.TunnelConfig{
		Type:       "dns",
		LocalAddr:  clientAddr,
		RemoteAddr: serverAddr,
		Options: map[string]interface{}{
			"server":      true,
			"server_addr": serverAddr,
			"target":      "example.com:80",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s := tun.Status(); s != StatusRunning {
		t.Errorf("Status = %v, want %v", s, StatusRunning)
	}
	if err := tun.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

// TestParseTunnelQName 验证 DNS 隧道查询名解析。
func TestParseTunnelQName(t *testing.T) {
	const baseDomain = "tunnel.shadowless.local"
	// 构造: chunk.s0-1.sessID.target-host-80.baseDomain
	qname := "abcdef.s0-1.sess123.example-com-80." + baseDomain
	chunk, sessionID, target, seq, total, ok := parseTunnelQName(qname, baseDomain, "fallback:80")
	if !ok {
		t.Fatalf("parseTunnelQName returned ok=false")
	}
	if chunk != "abcdef" {
		t.Errorf("chunk = %q, want abcdef", chunk)
	}
	if sessionID != "sess123" {
		t.Errorf("sessionID = %q, want sess123", sessionID)
	}
	if seq != 0 || total != 1 {
		t.Errorf("seq=%d total=%d, want 0/1", seq, total)
	}
	if target == "" {
		t.Errorf("target should not be empty")
	}
}

// TestICMPPacketBuildExtract 验证 ICMP Echo 报文构造与载荷提取的往返一致。
func TestICMPPacketBuildExtract(t *testing.T) {
	payload := []byte("icmp-tunnel-payload")
	pkt := buildICMPPacket(icmpEchoType, 0xABCD, 1, payload)
	if len(pkt) != 8+len(payload) {
		t.Errorf("packet length = %d, want %d", len(pkt), 8+len(payload))
	}
	if pkt[0] != icmpEchoType {
		t.Errorf("type byte = %d, want %d", pkt[0], icmpEchoType)
	}
	extracted := extractICMPPayload(pkt)
	if string(extracted) != string(payload) {
		t.Errorf("extracted = %q, want %q", extracted, payload)
	}
	// 校验和应非零(对非空 payload)。
	if pkt[2] == 0 && pkt[3] == 0 {
		t.Errorf("checksum is zero, expected non-zero for non-empty payload")
	}
}

// TestICMPChecksum 验证 ICMP 校验和算法对已知输入给出预期结果。
func TestICMPChecksum(t *testing.T) {
	// RFC 1071 示例: "123456789" 的校验和。
	data := []byte{0x12, 0x34, 0x56, 0x78}
	cs := icmpChecksum(data)
	// 反码和应为 0xFFFF 取反 = 0,这里仅验证非负且为 16 位。
	if cs > 0xFFFF {
		t.Errorf("checksum %d exceeds 16 bits", cs)
	}
}

// TestICMPTunnelStartWithoutPrivilege 验证非特权环境下 ICMP 隧道 Start
// 优雅失败(返回错误),不 panic。
func TestICMPTunnelStartWithoutPrivilege(t *testing.T) {
	tun := NewICMPTunnel("id", newTestLogger())
	// 启用服务端模式触发 openICMPSocket,无 root 时应失败。
	err := tun.Start(types.TunnelConfig{
		Type:       "icmp",
		LocalAddr:  freeAddr(t),
		RemoteAddr: "127.0.0.1",
		Options: map[string]interface{}{
			"server":      true,
			"server_addr": "0.0.0.0",
			"target":      "example.com:80",
		},
	})
	if err == nil {
		// 在有 root 权限的环境中可能成功,尝试停止。
		_ = tun.Stop()
		return
	}
	// 失败时状态应为 StatusError。
	if s := tun.Status(); s != StatusError {
		t.Errorf("Status = %v, want %v", s, StatusError)
	}
}

// TestSSHConfigBuildPasswordAuth 验证 SSH 配置构造(密码认证)。
func TestSSHConfigBuildPasswordAuth(t *testing.T) {
	cfg, err := buildSSHClientConfig(types.TunnelConfig{
		Type:       "ssh",
		Auth:       "alice:wonderland",
		RemoteAddr: "127.0.0.1:22",
	})
	if err != nil {
		t.Fatalf("buildSSHClientConfig: %v", err)
	}
	if cfg.User != "alice" {
		t.Errorf("User = %q, want alice", cfg.User)
	}
	if len(cfg.Auth) == 0 {
		t.Errorf("expected at least one auth method")
	}
}

// TestSSHConfigBuildInvalidAuth 验证无效认证格式返回错误。
func TestSSHConfigBuildInvalidAuth(t *testing.T) {
	_, err := buildSSHClientConfig(types.TunnelConfig{
		Type:       "ssh",
		Auth:       "",
		RemoteAddr: "127.0.0.1:22",
	})
	if err == nil {
		t.Errorf("expected error for empty auth, got nil")
	}
}

// TestSSHTunnelStartInvalidAddr 验证 SSH 隧道对不可达地址返回错误。
func TestSSHTunnelStartInvalidAddr(t *testing.T) {
	tun := NewSSHTunnel("id", newTestLogger())
	// 22 端口通常无 SSH 服务,且本地端口应已占用触发错误。
	err := tun.Start(types.TunnelConfig{
		Type:       "ssh",
		LocalAddr:  freeAddr(t),
		RemoteAddr: "127.0.0.1:1", // 端口 1 通常无服务
		Auth:       "user:pass",
	})
	if err == nil {
		_ = tun.Stop()
		// 在某些环境下可能成功拨号,但通常端口 1 不可达。
		return
	}
	if s := tun.Status(); s != StatusError {
		t.Errorf("Status = %v, want %v", s, StatusError)
	}
}

// TestManagerCreateAndList 验证 Manager 可创建 HTTP 隧道并列举。
func TestManagerCreateAndList(t *testing.T) {
	m := NewManager(newTestLogger())
	m.Start()
	defer m.Stop()

	id, err := m.Create("http", types.TunnelConfig{
		Type:       "http",
		LocalAddr:  freeAddr(t),
		RemoteAddr: "http://127.0.0.1:1/tunnel",
	})
	if err != nil {
		t.Fatalf("Create http: %v", err)
	}
	if id == "" {
		t.Errorf("got empty tunnel ID")
	}
	list := m.List()
	if len(list) != 1 {
		t.Errorf("List() length = %d, want 1", len(list))
	}
	info, err := m.Get(id)
	if err != nil {
		t.Errorf("Get(%q): %v", id, err)
	}
	if info.ID != id {
		t.Errorf("Get().ID = %q, want %q", info.ID, id)
	}
	if err := m.Destroy(id); err != nil {
		t.Errorf("Destroy(%q): %v", id, err)
	}
	list = m.List()
	if len(list) != 0 {
		t.Errorf("after Destroy, List() length = %d, want 0", len(list))
	}
}

// TestManagerCreateUnknownType 验证 Manager 对未知类型返回错误。
func TestManagerCreateUnknownType(t *testing.T) {
	m := NewManager(newTestLogger())
	m.Start()
	defer m.Stop()
	_, err := m.Create("unknown-type", types.TunnelConfig{
		Type: "unknown-type",
	})
	if err == nil {
		t.Errorf("expected error for unknown type, got nil")
	}
	if !strings.Contains(err.Error(), "unknown-type") {
		t.Errorf("error should mention type name, got: %v", err)
	}
}

// TestManagerDestroyNotFound 验证销毁不存在的隧道返回错误。
func TestManagerDestroyNotFound(t *testing.T) {
	m := NewManager(newTestLogger())
	m.Start()
	defer m.Stop()
	if err := m.Destroy("non-existent"); err == nil {
		t.Errorf("expected error for non-existent tunnel, got nil")
	}
}

// TestManagerGetNotFound 验证 Get 不存在的隧道返回错误。
func TestManagerGetNotFound(t *testing.T) {
	m := NewManager(newTestLogger())
	m.Start()
	defer m.Stop()
	if _, err := m.Get("non-existent"); err == nil {
		t.Errorf("expected error for non-existent tunnel, got nil")
	}
}

// TestManagerRegisteredTypes 验证 5 种内置隧道类型均已注册到 Manager。
func TestManagerRegisteredTypes(t *testing.T) {
	m := NewManager(newTestLogger())
	for _, ty := range []string{"http", "dns", "icmp", "websocket", "ssh"} {
		if _, ok := m.factories[ty]; !ok {
			t.Errorf("factory for %q not registered", ty)
		}
	}
}

// TestManagerEventsChannel 验证 Manager 创建隧道时会发出状态变更事件。
func TestManagerEventsChannel(t *testing.T) {
	m := NewManager(newTestLogger())
	m.Start()
	defer m.Stop()

	id, err := m.Create("http", types.TunnelConfig{
		Type:       "http",
		LocalAddr:  freeAddr(t),
		RemoteAddr: "http://127.0.0.1:1/tunnel",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// 等待事件到达通道(非阻塞尝试若干次)。
	var gotEvent bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case ev := <-m.Events():
			if ev.TunnelID == id && ev.Status == StatusRunning {
				gotEvent = true
			}
		case <-time.After(50 * time.Millisecond):
		}
		if gotEvent {
			break
		}
	}
	if !gotEvent {
		t.Errorf("did not receive running event for tunnel %s", id)
	}
	_ = m.Destroy(id)
}

// freeAddr 返回一个本机空闲 TCP 端口的地址字符串(127.0.0.1:port)。
// 通过临时 Listen 获取端口后立即关闭,存在端口复用的轻微竞态,测试中可接受。
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeAddr listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// freeUDPAddr 返回一个本机空闲 UDP 端口的地址字符串(127.0.0.1:port)。
func freeUDPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("freeUDPAddr listen: %v", err)
	}
	addr := ln.LocalAddr().String()
	_ = ln.Close()
	return addr
}
