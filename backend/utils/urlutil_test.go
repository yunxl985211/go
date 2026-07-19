package utils

import (
	"testing"
)

// TestParseURLValid 验证合法 URL 解析。
func TestParseURLValid(t *testing.T) {
	u, err := ParseURL("https://example.com:8443/path?a=1#frag")
	if err != nil {
		t.Fatalf("ParseURL error: %v", err)
	}
	if u.Scheme != "https" {
		t.Errorf("Scheme = %q, want https", u.Scheme)
	}
	if u.Host != "example.com:8443" {
		t.Errorf("Host = %q, want example.com:8443", u.Host)
	}
	if u.Path != "/path" {
		t.Errorf("Path = %q, want /path", u.Path)
	}
}

// TestParseURLInvalid 验证非法 URL 返回错误。
func TestParseURLInvalid(t *testing.T) {
	// 控制字符在 scheme 中会导致解析错误。
	_, err := ParseURL("ht\ntp://bad")
	if err == nil {
		t.Error("ParseURL should return error for invalid URL")
	}
}

// TestJoinURLBasic 验证基本拼接。
func TestJoinURLBasic(t *testing.T) {
	cases := []struct {
		base, path, want string
	}{
		{"https://example.com", "api/v1", "https://example.com/api/v1"},
		{"https://example.com/", "/api/v1", "https://example.com/api/v1"},
		{"https://example.com//", "api", "https://example.com/api"},
		{"https://example.com", "", "https://example.com"},
		{"https://example.com/", "", "https://example.com"},
		{"", "path", ""},
	}
	for _, c := range cases {
		got := JoinURL(c.base, c.path)
		if got != c.want {
			t.Errorf("JoinURL(%q, %q) = %q, want %q", c.base, c.path, got, c.want)
		}
	}
}

// TestAddQueryParam 验证追加查询参数。
func TestAddQueryParam(t *testing.T) {
	// 无原有 query。
	out := AddQueryParam("https://example.com/path", "a", "1")
	if out != "https://example.com/path?a=1" {
		t.Errorf("AddQueryParam new = %q", out)
	}
	// 有原有 query,应保留。
	out = AddQueryParam("https://example.com/path?x=2", "a", "1")
	if out != "https://example.com/path?a=1&x=2" {
		t.Errorf("AddQueryParam append = %q", out)
	}
}

// TestAddQueryParamEscape 验证 value 被转义。
func TestAddQueryParamEscape(t *testing.T) {
	out := AddQueryParam("https://example.com/", "q", "a b&c")
	// 空格与 & 应被转义。
	if out != "https://example.com/?q=a+b%26c" {
		t.Errorf("AddQueryParam escape = %q", out)
	}
}

// TestExtractDomain 验证域名提取。
func TestExtractDomain(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"https://example.com:8443/path?a=1", "example.com"},
		{"http://sub.example.com/", "sub.example.com"},
		{"https://EXAMPLE.COM", "EXAMPLE.COM"},
		{"example.com", ""},
		{"", ""},
	}
	for _, c := range cases {
		got := ExtractDomain(c.in)
		if got != c.want {
			t.Errorf("ExtractDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestIsHTTPS 验证 HTTPS 判断。
func TestIsHTTPS(t *testing.T) {
	cases := []struct {
		in  string
		want bool
	}{
		{"https://example.com", true},
		{"HTTPS://example.com", true},
		{"Https://example.com", true},
		{"http://example.com", false},
		{"ftp://example.com", false},
		{"example.com", false},
		{"", false},
	}
	for _, c := range cases {
		got := IsHTTPS(c.in)
		if got != c.want {
			t.Errorf("IsHTTPS(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
