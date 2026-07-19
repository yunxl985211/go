// protocol_confusion_test.go 提供 ProtocolConfusion 的单元测试。
package waf_bypass

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestHTTP09 验证 HTTP/0.9 风格请求格式: 仅 "GET path\r\n"。
func TestHTTP09(t *testing.T) {
	pc := NewProtocolConfusion()
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/test"},
	}
	out := pc.HTTP09(req)
	s := string(out)
	if !strings.HasPrefix(s, "GET /test") {
		t.Errorf("expected HTTP/0.9 to start with 'GET /test', got %q", s)
	}
	if strings.Contains(s, "Host:") {
		t.Errorf("HTTP/0.9 should not contain Host header: %q", s)
	}
	if !strings.HasSuffix(s, "\r\n") {
		t.Errorf("HTTP/0.9 should end with CRLF: %q", s)
	}
}

// TestPipeline 验证流水线请求: 多个请求依次拼接。
func TestPipeline(t *testing.T) {
	pc := NewProtocolConfusion()
	reqs := []*http.Request{
		{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/a"},
			Host:   "example.com",
		},
		{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/b"},
			Host:   "example.com",
		},
	}
	out := pc.Pipeline(reqs)
	s := string(out)
	if !strings.Contains(s, "GET /a HTTP/1.1") {
		t.Errorf("expected 'GET /a HTTP/1.1' in pipeline: %q", s)
	}
	if !strings.Contains(s, "GET /b HTTP/1.1") {
		t.Errorf("expected 'GET /b HTTP/1.1' in pipeline: %q", s)
	}
}

// TestMalformedHeader 验证畸形 Header 请求: 包含 Content-Length: -1 与双 Content-Type。
func TestMalformedHeader(t *testing.T) {
	pc := NewProtocolConfusion()
	req := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/"},
		Host:   "example.com",
	}
	out := pc.MalformedHeader(req)
	s := string(out)
	if !strings.Contains(s, "Content-Length: -1") {
		t.Errorf("expected malformed Content-Length: -1 in %q", s)
	}
	// 双 Content-Type 应出现至少两次。
	if strings.Count(s, "Content-Type:") < 2 {
		t.Errorf("expected at least 2 Content-Type headers in %q", s)
	}
}

// TestTransferEncodingManipulation 验证 Transfer-Encoding 操控请求: 包含多种 chunked 变体。
func TestTransferEncodingManipulation(t *testing.T) {
	pc := NewProtocolConfusion()
	req := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "http", Host: "example.com", Path: "/"},
		Host:   "example.com",
	}
	out := pc.TransferEncodingManipulation(req)
	s := string(out)
	if strings.Count(s, "Transfer-Encoding:") < 3 {
		t.Errorf("expected at least 3 Transfer-Encoding headers in %q", s)
	}
	if !strings.Contains(s, "chunked") {
		t.Errorf("expected 'chunked' in Transfer-Encoding: %q", s)
	}
	if !strings.Contains(s, "identity") {
		t.Errorf("expected 'identity' in Transfer-Encoding: %q", s)
	}
}

// TestProtocolConfusionNil 验证 nil 请求返回 nil。
func TestProtocolConfusionNil(t *testing.T) {
	pc := NewProtocolConfusion()
	if got := pc.HTTP09(nil); got != nil {
		t.Errorf("HTTP09(nil) = %v, want nil", got)
	}
	if got := pc.MalformedHeader(nil); got != nil {
		t.Errorf("MalformedHeader(nil) = %v, want nil", got)
	}
	if got := pc.TransferEncodingManipulation(nil); got != nil {
		t.Errorf("TransferEncodingManipulation(nil) = %v, want nil", got)
	}
}
