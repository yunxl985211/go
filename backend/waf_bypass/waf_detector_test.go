// waf_detector_test.go 提供 WAFDetector 的单元测试。
// 由于真实 WAF 检测依赖网络,此处主要测试签名编译与匹配逻辑的内部一致性。
package waf_bypass

import (
	"testing"

	"shadowless/backend/embed"
	"shadowless/backend/logger"
)

// TestNewWAFDetectorWithSignatures 验证加载签名后构造 WAFDetector 不出错,
// 且内部 signatures 列表与 embed 中签名数一致。
func TestNewWAFDetectorWithSignatures(t *testing.T) {
	if err := embed.Load(); err != nil {
		t.Fatalf("embed.Load failed: %v", err)
	}
	d := NewWAFDetector(nil, logger.Default())
	if d == nil {
		t.Fatal("NewWAFDetector returned nil")
	}
	if len(d.signatures) == 0 {
		t.Error("expected signatures to be loaded, got 0")
	}
	// 确保所有签名都有 Name。
	for i, cs := range d.signatures {
		if cs.original.Name == "" {
			t.Errorf("signature[%d] has empty Name", i)
		}
	}
}

// TestClassifyWaf 验证 classifyWaf 对常见 WAF 名称的分类正确。
func TestClassifyWaf(t *testing.T) {
	cases := map[string]string{
		"Cloudflare":          "cloud",
		"AWS WAF":             "cloud",
		"Akamai":              "cloud",
		"AliYun Dun":          "cloud",
		"ModSecurity":         "oss",
		"Wordfence":           "oss",
		"F5 BIG-IP ASM":       "appliance",
		"Chaitin SafeLine":    "appliance",
		"Sangfor WAF":         "appliance",
		"Unknown WAF Vendor":  "unknown",
	}
	for name, want := range cases {
		if got := classifyWaf(name); got != want {
			t.Errorf("classifyWaf(%q) = %q, want %q", name, got, want)
		}
	}
}

// TestNormalizeTargetURL 验证目标 URL 规范化逻辑。
func TestNormalizeTargetURL(t *testing.T) {
	cases := []struct {
		input string
		want  string
		err   bool
	}{
		{"example.com", "http://example.com", false},
		{"http://example.com", "http://example.com", false},
		{"https://example.com:8443/path", "https://example.com:8443/path", false},
		{"", "", true},
	}
	for _, c := range cases {
		got, err := normalizeTargetURL(c.input)
		if c.err {
			if err == nil {
				t.Errorf("normalizeTargetURL(%q) expected error, got nil", c.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeTargetURL(%q) unexpected error: %v", c.input, err)
			continue
		}
		if got != c.want {
			t.Errorf("normalizeTargetURL(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

// TestMatchSignatureScoring 验证签名匹配的命中维度计算逻辑。
// 构造一个已知 WAF 响应(Cloudflare 风格),验证 header/cookie/body 维度命中。
func TestMatchSignatureScoring(t *testing.T) {
	if err := embed.Load(); err != nil {
		t.Fatalf("embed.Load failed: %v", err)
	}
	d := NewWAFDetector(nil, logger.Default())
	// 找到 Cloudflare 签名。
	var cf *compiledWafSignature
	for i := range d.signatures {
		if d.signatures[i].original.Name == "Cloudflare" {
			cf = &d.signatures[i]
			break
		}
	}
	if cf == nil {
		t.Fatal("Cloudflare signature not found")
	}
	// 构造 Cloudflare 风格响应。
	resp := &wafProbeResponse{
		statusCode: 403,
		headers: map[string]string{
			"server":  "cloudflare",
			"cf-ray":  "abc123-LAX",
		},
		cookies: "__cf_bm=abc",
		body:    "cloudflare blocked request cf-ray",
	}
	matched, dim := d.matchSignature(resp, cf)
	if !matched {
		t.Error("expected Cloudflare signature to match")
	}
	if dim < 3 {
		t.Errorf("expected at least 3 dimensions matched, got %d", dim)
	}
}

// TestMatchSignatureNoHit 验证不匹配的响应返回 false。
func TestMatchSignatureNoHit(t *testing.T) {
	if err := embed.Load(); err != nil {
		t.Fatalf("embed.Load failed: %v", err)
	}
	d := NewWAFDetector(nil, logger.Default())
	var cf *compiledWafSignature
	for i := range d.signatures {
		if d.signatures[i].original.Name == "Cloudflare" {
			cf = &d.signatures[i]
			break
		}
	}
	if cf == nil {
		t.Fatal("Cloudflare signature not found")
	}
	// 构造一个明显不匹配的响应。
	resp := &wafProbeResponse{
		statusCode: 200,
		headers:    map[string]string{"server": "nginx"},
		cookies:    "",
		body:       "Welcome to my homepage",
	}
	matched, _ := d.matchSignature(resp, cf)
	if matched {
		t.Error("expected Cloudflare signature NOT to match a benign response")
	}
}
