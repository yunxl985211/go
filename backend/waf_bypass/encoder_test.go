// encoder_test.go 提供 EncoderEvasion 的单元测试。
package waf_bypass

import (
	"strings"
	"testing"
)

// TestEncoderBase64 验证 base64 编码。
func TestEncoderBase64(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("SELECT * FROM users")
	out, err := e.Apply(input, map[string]interface{}{"algorithm": "base64"})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(out) == 0 {
		t.Error("expected non-empty output")
	}
	// base64 不应包含原始 SELECT 子串。
	if strings.Contains(string(out), "SELECT") {
		t.Errorf("base64 should not contain plaintext: %s", out)
	}
}

// TestEncoderURL 验证 URL 编码: 空格应被编码为 +。
func TestEncoderURL(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("a b c")
	out, err := e.Apply(input, map[string]interface{}{"algorithm": "url"})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if strings.Contains(string(out), " ") {
		t.Errorf("url encode should not contain spaces: %s", out)
	}
}

// TestEncoderHex 验证十六进制编码。
func TestEncoderHex(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("AB")
	out, err := e.Apply(input, map[string]interface{}{"algorithm": "hex"})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if string(out) != "4142" {
		t.Errorf("hex encode of 'AB' = %s, want 4142", out)
	}
}

// TestEncoderHtmlEntity 验证 HTML 实体编码。
func TestEncoderHtmlEntity(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("<script>")
	out, err := e.Apply(input, map[string]interface{}{"algorithm": "html_entity"})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "<") {
		t.Errorf("html entity should not contain raw '<': %s", s)
	}
	if !strings.Contains(s, "&#") {
		t.Errorf("html entity should contain '&#': %s", s)
	}
}

// TestEncoderDoubleEncode 验证二次 URL 编码: 输出应比一次编码更长。
func TestEncoderDoubleEncode(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("a b c")
	out, err := e.Apply(input, map[string]interface{}{"algorithm": "double_encode"})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	once, _ := e.Apply(input, map[string]interface{}{"algorithm": "url"})
	if len(out) <= len(once) {
		t.Errorf("double_encode len=%d should > url len=%d", len(out), len(once))
	}
}

// TestEncoderIterations 验证迭代次数控制: 2 次 base64 应等于先编码再编码。
func TestEncoderIterations(t *testing.T) {
	e := NewEncoderEvasion()
	input := []byte("payload")
	out2, err := e.Apply(input, map[string]interface{}{"algorithm": "base64", "iterations": 2})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	once, _ := e.Apply(input, map[string]interface{}{"algorithm": "base64"})
	twice, _ := e.Apply(once, map[string]interface{}{"algorithm": "base64"})
	if string(out2) != string(twice) {
		t.Errorf("iterations=2 expected %s, got %s", twice, out2)
	}
}

// TestEncoderUnknownAlgorithm 验证未知 algorithm 返回错误。
func TestEncoderUnknownAlgorithm(t *testing.T) {
	e := NewEncoderEvasion()
	_, err := e.Apply([]byte("x"), map[string]interface{}{"algorithm": "rot13"})
	if err == nil {
		t.Error("expected error for unknown algorithm")
	}
}

// TestEncoderName 验证 Name 返回 "encoder"。
func TestEncoderName(t *testing.T) {
	e := NewEncoderEvasion()
	if e.Name() != "encoder" {
		t.Errorf("Name = %q, want encoder", e.Name())
	}
}
