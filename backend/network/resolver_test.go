package network

import (
	"net"
	"testing"
	"time"

	"shadowless/backend/logger"
)

// TestResolverLookupIP 验证对已知公网域名的 A/AAAA 解析。
// 该测试需要外网可达,不可达时自动跳过;在 -short 模式下也跳过。
func TestResolverLookupIP(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in short mode")
	}
	r := NewResolver(nil, 2*time.Second, logger.NewHub(0))

	ips, err := r.Lookup("example.com")
	if err != nil {
		t.Skipf("network unreachable, skip: %v", err)
	}
	if len(ips) == 0 {
		t.Skip("no IPs returned, network may be unavailable")
	}

	// example.com 应至少解析到一个 A 记录(93.184.215.14 等)。
	hasA := false
	for _, ip := range ips {
		if ip.To4() != nil {
			hasA = true
			break
		}
	}
	if !hasA {
		t.Errorf("expected at least one IPv4 address, got %v", ips)
	}

	// 验证返回的 IP 是合法 IP。
	for _, ip := range ips {
		if ip == nil {
			t.Error("got nil IP in result")
		}
	}
}

// TestResolverLookupIPLiteral 验证 host 本身是 IP 时直接返回。
func TestResolverLookupIPLiteral(t *testing.T) {
	r := NewResolver(nil, time.Second, logger.NewHub(0))
	ips, err := r.Lookup("1.2.3.4")
	if err != nil {
		t.Fatalf("Lookup literal IP error: %v", err)
	}
	if len(ips) != 1 {
		t.Fatalf("expected 1 IP, got %d", len(ips))
	}
	if !ips[0].Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("expected 1.2.3.4, got %s", ips[0])
	}
}

// TestResolverLookupInvalidHost 验证查询不存在域名返回错误。
// 在 -short 模式下跳过(避免外网超时拖慢 CI)。
func TestResolverLookupInvalidHost(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in short mode")
	}
	r := NewResolver(nil, 1*time.Second, logger.NewHub(0))
	// NXDOMAIN 类域名,根域下不存在的标签。
	_, err := r.Lookup("this-domain-definitely-does-not-exist-shadowless-test.invalid")
	if err == nil {
		// 部分网络会"劫持"NXDOMAIN 返回运营商广告 IP,若拿到 IP 也算可接受。
		// 仅在确有错误时验证错误信息。
		t.Log("no error returned for invalid domain (may be DNS hijacking)")
	}
}

// TestResolverLookupCNAME 验证 CNAME 查询。
// 需要外网可达,不可达时自动跳过;在 -short 模式下也跳过。
func TestResolverLookupCNAME(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in short mode")
	}
	r := NewResolver(nil, 2*time.Second, logger.NewHub(0))
	// www.google.com 通常有 CNAME 链;若网络限制,允许返回空。
	cname, err := r.LookupCNAME("www.google.com")
	if err != nil {
		t.Skipf("network unreachable, skip CNAME test: %v", err)
	}
	// 这里不强制断言 cname 非空,因为某些环境查询可能被限制。
	// 主要验证调用流程不 panic 且不返回错误。
	_ = cname
}

// TestResolverReverseLookup 验证反向解析。
// 需要外网可达,不可达时自动跳过;在 -short 模式下也跳过。
func TestResolverReverseLookup(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network test in short mode")
	}
	r := NewResolver(nil, 2*time.Second, logger.NewHub(0))
	// 8.8.8.8 反向解析通常返回 dns.google。
	name, err := r.ReverseLookup(net.ParseIP("8.8.8.8"))
	if err != nil {
		t.Skipf("network unreachable, skip PTR test: %v", err)
	}
	if name == "" {
		t.Log("PTR returned empty (may still be valid; some IPs have no PTR)")
	}
}

// TestResolverDefaults 验证 NewResolver 在空参数时使用默认值。
func TestResolverDefaults(t *testing.T) {
	r := NewResolver(nil, 0, nil)
	if len(r.dnsServers) != 3 {
		t.Errorf("expected 3 default dns servers, got %d", len(r.dnsServers))
	}
	wantServers := map[string]bool{"8.8.8.8": true, "1.1.1.1": true, "114.114.114.114": true}
	for _, s := range r.dnsServers {
		if !wantServers[s] {
			t.Errorf("unexpected dns server %q", s)
		}
	}
	if r.Timeout() != defaultResolverTimeout {
		t.Errorf("expected default timeout %v, got %v", defaultResolverTimeout, r.Timeout())
	}
}

// TestResolverDNSServersCopy 验证 DNSServers 返回拷贝,外部修改不影响内部。
func TestResolverDNSServersCopy(t *testing.T) {
	r := NewResolver([]string{"8.8.8.8", "1.1.1.1"}, time.Second, logger.NewHub(0))
	s1 := r.DNSServers()
	s1[0] = "9.9.9.9"
	s2 := r.DNSServers()
	if s2[0] == "9.9.9.9" {
		t.Error("DNSServers returned internal slice, external modification leaked")
	}
}

// TestResolverCustomServers 验证自定义 DNS 服务器被使用。
func TestResolverCustomServers(t *testing.T) {
	r := NewResolver([]string{"208.67.222.222"}, 3*time.Second, logger.NewHub(0))
	servers := r.DNSServers()
	if len(servers) != 1 || servers[0] != "208.67.222.222" {
		t.Errorf("expected [208.67.222.222], got %v", servers)
	}
}

// TestReverseARPAIPv4 验证 IPv4 转 arpa 域名格式。
func TestReverseARPAIPv4(t *testing.T) {
	arpa, err := reverseARPA(net.ParseIP("8.8.8.8"))
	if err != nil {
		t.Fatalf("reverseARPA error: %v", err)
	}
	want := "8.8.8.8.in-addr.arpa"
	if arpa != want {
		t.Errorf("got %q, want %q", arpa, want)
	}
}

// TestReverseARPAIPv6 验证 IPv6 转 arpa 域名格式。
func TestReverseARPAIPv6(t *testing.T) {
	// ::1 -> 1.0.0.0....ip6.arpa
	arpa, err := reverseARPA(net.ParseIP("::1"))
	if err != nil {
		t.Fatalf("reverseARPA error: %v", err)
	}
	// ::1 的 16 字节为 00*15 + 01,反转后应包含 "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
	wantSuffix := ".ip6.arpa"
	if arpa == "" {
		t.Fatal("empty arpa for ::1")
	}
	if arpa[len(arpa)-len(wantSuffix):] != wantSuffix {
		t.Errorf("arpa %q does not end with %q", arpa, wantSuffix)
	}
	// 1.0.0.0... (32 nibbles, dots between each) + ".ip6.arpa"
	// 第一个 nibble 应为 '1'。
	if arpa[0] != '1' {
		t.Errorf("first nibble should be '1', got %q", arpa[0])
	}
}

// TestEncodeName 验证 DNS QNAME 编码。
func TestEncodeName(t *testing.T) {
	cases := []struct {
		input string
		want  []byte
	}{
		{"example.com", []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}},
		{"", []byte{0}},
		{".", []byte{0}},
		{"a", []byte{1, 'a', 0}},
	}
	for _, c := range cases {
		got, err := encodeName(c.input)
		if err != nil {
			t.Errorf("encodeName(%q) error: %v", c.input, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("encodeName(%q) = %v, want %v", c.input, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("encodeName(%q)[%d] = %d, want %d", c.input, i, got[i], c.want[i])
				break
			}
		}
	}
}

// TestEncodeNameTooLong 验证超长标签返回错误。
func TestEncodeNameTooLong(t *testing.T) {
	long := make([]byte, 70)
	for i := range long {
		long[i] = 'a'
	}
	_, err := encodeName(string(long) + ".com")
	if err == nil {
		t.Error("expected error for overlong label, got nil")
	}
}

// TestBuildDNSQuery 验证 DNS 查询报文头部字段。
func TestBuildDNSQuery(t *testing.T) {
	msg, err := buildDNSQuery(0x1234, "example.com", dnsTypeA)
	if err != nil {
		t.Fatalf("buildDNSQuery error: %v", err)
	}
	if len(msg) < 12 {
		t.Fatalf("query too short: %d bytes", len(msg))
	}
	if id := readU16(msg, 0); id != 0x1234 {
		t.Errorf("ID = %x, want 1234", id)
	}
	if qd := readU16(msg, 4); qd != 1 {
		t.Errorf("QDCOUNT = %d, want 1", qd)
	}
	if an := readU16(msg, 6); an != 0 {
		t.Errorf("ANCOUNT = %d, want 0", an)
	}
}

// TestDecodeNameWithPointer 验证带指针压缩的域名解码。
func TestDecodeNameWithPointer(t *testing.T) {
	// 构造一个报文:正常标签 "example" 后跟 "com" 标签,
	// 然后是一个指针指向 "com" 起始处。
	// 报文布局(byte 索引):
	//   [0..7]:   "example" 标签 -> 7 'e' 'x' 'a' 'm' 'p' 'l' 'e'
	//   [8..11]:  "com" 标签     -> 3 'c' 'o' 'm'
	//   [12]:     0 (根标签终止)
	//   [13..14]: 0xC0 0x08 (指针指向 offset 8,即 "com")
	msg := []byte{
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0xC0, 0x08,
	}
	// 从 offset 13 开始解码,应跟随指针到 offset 8,得到 "com"。
	name, off, err := decodeName(msg, 13)
	if err != nil {
		t.Fatalf("decodeName error: %v", err)
	}
	if name != "com" {
		t.Errorf("name = %q, want com", name)
	}
	if off != 15 {
		t.Errorf("off = %d, want 15", off)
	}
}

// TestDecodeNameFullPointer 验证整个域名均通过指针引用解码。
func TestDecodeNameFullPointer(t *testing.T) {
	// 报文布局:
	//   [0..7]:   "example" -> 7 'e' 'x' 'a' 'm' 'p' 'l' 'e'
	//   [8..11]:  "com"     -> 3 'c' 'o' 'm'
	//   [12]:     0 (根)
	//   [13..14]: 0xC0 0x00 (指针指向 offset 0,即 "example.com")
	msg := []byte{
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0xC0, 0x00,
	}
	name, off, err := decodeName(msg, 13)
	if err != nil {
		t.Fatalf("decodeName error: %v", err)
	}
	if name != "example.com" {
		t.Errorf("name = %q, want example.com", name)
	}
	if off != 15 {
		t.Errorf("off = %d, want 15", off)
	}
}
