// fragmentor_test.go 提供 Fragmentor 的单元测试。
package waf_bypass

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestFragmentString 验证字符串 payload 分片: 拼接后等于原串。
func TestFragmentString(t *testing.T) {
	f := NewFragmentor(nil)
	payload := "SELECT UNION FROM users"
	parts := f.Fragment(payload, 3)
	if len(parts) != 3 {
		t.Fatalf("expected 3 parts, got %d", len(parts))
	}
	joined := strings.Join(parts, "")
	if joined != payload {
		t.Errorf("joined %q != original %q", joined, payload)
	}
}

// TestFragmentStringChunksOne 验证 chunks=1 时返回原串单元素。
func TestFragmentStringChunksOne(t *testing.T) {
	f := NewFragmentor(nil)
	payload := "payload"
	parts := f.Fragment(payload, 1)
	if len(parts) != 1 || parts[0] != payload {
		t.Errorf("chunks=1 should return [original], got %v", parts)
	}
}

// TestFragmentStringEmpty 验证空串返回 [""]
func TestFragmentStringEmpty(t *testing.T) {
	f := NewFragmentor(nil)
	parts := f.Fragment("", 3)
	if len(parts) != 1 || parts[0] != "" {
		t.Errorf("empty payload should return [\"\"], got %v", parts)
	}
}

// TestFragmentHTTPGet 验证 GET 请求的查询参数分片。
func TestFragmentHTTPGet(t *testing.T) {
	f := NewFragmentor(nil)
	req := &http.Request{
		Method: http.MethodGet,
		URL: &url.URL{
			Scheme:   "http",
			Host:     "example.com",
			Path:     "/",
			RawQuery: "a=1&b=2&c=3",
		},
	}
	reqs := f.FragmentHTTP(req, 2)
	if len(reqs) != 2 {
		t.Fatalf("expected 2 fragmented requests, got %d", len(reqs))
	}
	// 验证所有分片合起来包含全部参数。
	combined := reqs[0].URL.RawQuery + "&" + reqs[1].URL.RawQuery
	for _, k := range []string{"a=1", "b=2", "c=3"} {
		if !strings.Contains(combined, k) {
			t.Errorf("expected %s in combined %s", k, combined)
		}
	}
}

// TestFragmentHTTPPost 验证 POST 请求体分片。
func TestFragmentHTTPPost(t *testing.T) {
	f := NewFragmentor(nil)
	body := "SELECT UNION FROM users WHERE id=1"
	req, err := http.NewRequest(http.MethodPost, "http://example.com/",
		io.NopCloser(strings.NewReader(body)))
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	reqs := f.FragmentHTTP(req, 3)
	if len(reqs) != 3 {
		t.Fatalf("expected 3 fragmented requests, got %d", len(reqs))
	}
	// 验证各分片请求体拼接后等于原请求体。
	var combined strings.Builder
	for _, r := range reqs {
		if r.Body != nil {
			data, _ := io.ReadAll(r.Body)
			combined.Write(data)
		}
	}
	if combined.String() != body {
		t.Errorf("combined body %q != original %q", combined.String(), body)
	}
}

// TestFragmentHTTPNilRequest 验证 nil 请求返回 nil。
func TestFragmentHTTPNilRequest(t *testing.T) {
	f := NewFragmentor(nil)
	if got := f.FragmentHTTP(nil, 3); got != nil {
		t.Errorf("FragmentHTTP(nil) = %v, want nil", got)
	}
}
