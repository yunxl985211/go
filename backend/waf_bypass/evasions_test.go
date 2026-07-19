// evasions_test.go 提供 Evasion 实现的单元测试。
// 主要验证各变换的输出特性: 不修改输入、非空输入产生非空输出、变换语义正确。
package waf_bypass

import (
	"bytes"
	"strings"
	"testing"
)

// TestRandomCaseEvasion 验证大小写变换: 输出长度与输入一致,且字母字符被翻转过。
func TestRandomCaseEvasion(t *testing.T) {
	e := RandomCaseEvasion{}
	input := []byte("SELECT UNION FROM")
	out, err := e.Apply(input, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(out) != len(input) {
		t.Errorf("length mismatch: in=%d out=%d", len(input), len(out))
	}
	// 不应与输入完全相同(随机翻转下概率极低)。
	if bytes.Equal(out, input) {
		t.Errorf("expected case to be randomized, got same: %s", out)
	}
	// Name 检查。
	if e.Name() != "random_case" {
		t.Errorf("Name = %q, want random_case", e.Name())
	}
	// 空输入。
	if _, err := e.Apply(nil, nil); err != nil {
		t.Errorf("empty input should not error: %v", err)
	}
}

// TestKeywordReplaceEvasion 验证关键字替换: SELECT -> SeLeCt。
func TestKeywordReplaceEvasion(t *testing.T) {
	e := KeywordReplaceEvasion{}
	input := []byte("SELECT * FROM users")
	out, err := e.Apply(input, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if bytes.Equal(out, input) {
		t.Errorf("expected keyword replacement, got same: %s", out)
	}
	if !strings.Contains(string(out), "SeLeCt") {
		t.Errorf("expected SeLeCt in output, got %s", out)
	}
	if !strings.Contains(string(out), "FrOm") {
		t.Errorf("expected FrOm in output, got %s", out)
	}
}

// TestHPPEvasion 验证 HPP 输出格式: 同名参数多次出现,以 & 分隔。
func TestHPPEvasion(t *testing.T) {
	e := HPPEvasion{}
	input := []byte("id=1 UNION SELECT")
	out, err := e.Apply(input, map[string]interface{}{"count": 2})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	s := string(out)
	// 应有至少两个 "id=" 出现。
	if strings.Count(s, "id=") < 2 {
		t.Errorf("expected at least 2 'id=' occurrences, got %d in %s", strings.Count(s, "id="), s)
	}
	// 应有 & 分隔符。
	if !strings.Contains(s, "&") {
		t.Errorf("expected & separator in %s", s)
	}
}

// TestChunkedTransferEvasion 验证 chunked 编码输出以 "0\r\n\r\n" 结尾。
func TestChunkedTransferEvasion(t *testing.T) {
	e := ChunkedTransferEvasion{}
	input := []byte("SELECT * FROM users")
	out, err := e.Apply(input, map[string]interface{}{"chunks": 3})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	s := string(out)
	if !strings.HasSuffix(s, "0\r\n\r\n") {
		t.Errorf("expected chunked encoding ending with '0\\r\\n\\r\\n', got %q", s)
	}
	// 应包含至少一个 \r\n 分隔的 chunk size。
	if !strings.Contains(s, "\r\n") {
		t.Errorf("expected CRLF in chunked output: %q", s)
	}
}

// TestNullByteEvasion 验证 NUL 字节插入。
func TestNullByteEvasion(t *testing.T) {
	e := NullByteEvasion{}
	input := []byte("SELECT")
	out, err := e.Apply(input, map[string]interface{}{"positions": []int{3}})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !bytes.Contains(out, []byte{0}) {
		t.Errorf("expected NUL byte in output: %q", out)
	}
	// 长度应增加 1。
	if len(out) != len(input)+1 {
		t.Errorf("length should be input+1, got in=%d out=%d", len(input), len(out))
	}
}

// TestCommentInsertionEvasion 验证注释插入: 在 token 中间插入 /**/。
func TestCommentInsertionEvasion(t *testing.T) {
	e := CommentInsertionEvasion{}
	input := []byte("UNION SELECT")
	out, err := e.Apply(input, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !strings.Contains(string(out), "/**/") {
		t.Errorf("expected /**/ in output: %s", out)
	}
}

// TestFragmentInjectionEvasion 验证分片注入: 输出包含 /**/ 分隔符。
func TestFragmentInjectionEvasion(t *testing.T) {
	e := FragmentInjectionEvasion{}
	input := []byte("UNIONSELECTFROM")
	out, err := e.Apply(input, map[string]interface{}{"chunks": 3})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !strings.Contains(string(out), "/**/") {
		t.Errorf("expected /**/ in output: %s", out)
	}
}

// TestContentTypeSwitchEvasion 验证 multipart 包装。
func TestContentTypeSwitchEvasion(t *testing.T) {
	e := ContentTypeSwitchEvasion{}
	input := []byte("payload=1 UNION SELECT")
	out, err := e.Apply(input, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "Content-Disposition: form-data") {
		t.Errorf("expected Content-Disposition in multipart output: %s", s)
	}
	if !strings.Contains(s, "------shadowless") {
		t.Errorf("expected boundary in multipart output: %s", s)
	}
	if !bytes.Contains(out, input) {
		t.Errorf("expected input embedded in output: %s", s)
	}
}

// TestUnicodeEvasion 验证 Unicode 转义输出。
func TestUnicodeEvasion(t *testing.T) {
	e := UnicodeEvasion{}
	// 输入包含非 ASCII 字符,应被转义为 \uXXXX。
	input := []byte("中文 payload")
	out, err := e.Apply(input, nil)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "\\u") {
		t.Errorf("expected \\u escape in output: %s", s)
	}
}
