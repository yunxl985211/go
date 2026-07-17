package utils

import (
	"testing"
)

// TestParsePortRange 验证端口范围解析
func TestParsePortRange(t *testing.T) {
	cases := []struct {
		input string
		want  int
	}{
		{"80", 1},
		{"80,443,8080", 3},
		{"1-10", 10},
		{"80,443,1000-1005", 8}, // 3 + 6
		{"1-5;7-9", 8},
	}
	for _, c := range cases {
		ports, err := ParsePortRange(c.input)
		if err != nil {
			t.Errorf("ParsePortRange(%q): %v", c.input, err)
			continue
		}
		if len(ports) != c.want {
			t.Errorf("ParsePortRange(%q): got %d ports, want %d (%v)", c.input, len(ports), c.want, ports)
		}
	}

	// 错误场景
	if _, err := ParsePortRange("99999"); err == nil {
		t.Error("expected error for port > 65535")
	}
	if _, err := ParsePortRange("abc"); err == nil {
		t.Error("expected error for non-numeric")
	}
}

// TestParseCIDR 验证 CIDR 与 IP 段解析
func TestParseCIDR(t *testing.T) {
	// 单 IP
	ips, err := ParseCIDR("192.168.1.1")
	if err != nil || len(ips) != 1 || ips[0] != "192.168.1.1" {
		t.Errorf("single ip: %v %v", ips, err)
	}
	// /30 = 4 个地址，去掉网络号与广播，剩 2 个可用
	ips, err = ParseCIDR("192.168.1.0/30")
	if err != nil {
		t.Errorf("/30: %v", err)
	}
	if len(ips) != 2 {
		t.Errorf("/30: expected 2 usable, got %d (%v)", len(ips), ips)
	}
	// 范围：192.168.1.1-3
	ips, err = ParseCIDR("192.168.1.1-3")
	if err != nil {
		t.Errorf("range: %v", err)
	}
	if len(ips) != 3 {
		t.Errorf("range: expected 3, got %d (%v)", len(ips), ips)
	}
}

// TestParseTarget 验证目标解析
func TestParseTarget(t *testing.T) {
	// URL
	ts, err := ParseTarget("http://example.com/login")
	if err != nil || len(ts) != 1 || ts[0].Type != TargetTypeURL {
		t.Errorf("url: %v %v", ts, err)
	}
	// 单 IP
	ts, err = ParseTarget("192.168.1.1")
	if err != nil || len(ts) != 1 || ts[0].Type != TargetTypeIP {
		t.Errorf("ip: %v %v", ts, err)
	}
	// 域名
	ts, err = ParseTarget("example.com")
	if err != nil || len(ts) != 1 || ts[0].Type != TargetTypeDomain {
		t.Errorf("domain: %v %v", ts, err)
	}
	// CIDR
	ts, err = ParseTarget("192.168.1.0/30")
	if err != nil || len(ts) != 2 {
		t.Errorf("cidr: %v %v", ts, err)
	}
}

// TestIsPrivateIP 验证私网 IP 判断
func TestIsPrivateIP(t *testing.T) {
	private := []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1"}
	for _, ip := range private {
		if !IsPrivateIP(ip) {
			t.Errorf("expected %s to be private", ip)
		}
	}
	public := []string{"8.8.8.8", "1.1.1.1"}
	for _, ip := range public {
		if IsPrivateIP(ip) {
			t.Errorf("expected %s to be public", ip)
		}
	}
}

// TestCryptoUtils 验证密码学工具
func TestCryptoUtils(t *testing.T) {
	if MD5("hello") != "5d41402abc4b2a76b9719d911017c592" {
		t.Errorf("md5 mismatch: %s", MD5("hello"))
	}
	if SHA256("hello") != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Errorf("sha256 mismatch: %s", SHA256("hello"))
	}

	// Base64
	encoded := Base64Encode("test")
	decoded, err := Base64Decode(encoded)
	if err != nil || decoded != "test" {
		t.Errorf("base64 round-trip failed: %s -> %s (%v)", "test", encoded, err)
	}

	// URL 编码
	if got := URLEncode("a b/c"); got != "a%20b%2Fc" {
		t.Errorf("url encode: got %q", got)
	}
	dec, err := URLDecode("a%20b%2Fc")
	if err != nil || dec != "a b/c" {
		t.Errorf("url decode: %q (%v)", dec, err)
	}

	// AES
	key := []byte("0123456789abcdef")
	plain := []byte("sensitive data here")
	ct, err := AESEncrypt(plain, key)
	if err != nil {
		t.Fatalf("aes encrypt: %v", err)
	}
	pt, err := AESDecrypt(ct, key)
	if err != nil {
		t.Fatalf("aes decrypt: %v", err)
	}
	if string(pt) != string(plain) {
		t.Errorf("aes round-trip: got %q, want %q", pt, plain)
	}
}

// TestDictManager 验证字典管理
func TestDictManager(t *testing.T) {
	d := NewDictManager()
	if len(d.Users()) == 0 {
		t.Error("expected default users")
	}
	if len(d.Passwords()) == 0 {
		t.Error("expected default passwords")
	}
	pairs := d.ComboPairs(10)
	if len(pairs) != 10 {
		t.Errorf("expected 10 pairs, got %d", len(pairs))
	}
	if pairs[0].User == "" || pairs[0].Pass == "" {
		t.Error("expected non-empty pair")
	}
}
