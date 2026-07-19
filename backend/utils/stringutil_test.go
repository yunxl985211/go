package utils

import (
	"strings"
	"testing"
)

// TestRandomCasePreservesNonLetters 验证非字母字符保持不变。
func TestRandomCasePreservesNonLetters(t *testing.T) {
	// 反复运行,确保非字母字符始终不变。
	for i := 0; i < 50; i++ {
		s := "12345 !@#$%"
		out := RandomCase(s)
		if out != s {
			t.Errorf("RandomCase changed non-letters: %q -> %q", s, out)
		}
	}
}

// TestRandomCaseEmpty 验证空字符串保持空。
func TestRandomCaseEmpty(t *testing.T) {
	if s := RandomCase(""); s != "" {
		t.Errorf("RandomCase(\"\") = %q, want empty", s)
	}
}

// TestRandomCaseLengthAndLetters 验证长度与字母集合保持。
func TestRandomCaseLengthAndLetters(t *testing.T) {
	in := "AbCdEfGh"
	out := RandomCase(in)
	if len(out) != len(in) {
		t.Errorf("RandomCase length changed: %d -> %d", len(in), len(out))
	}
	// 字符集合(忽略大小写)应保持。
	inLower := strings.ToLower(in)
	outLower := strings.ToLower(out)
	if inLower != outLower {
		t.Errorf("RandomCase changed letter set: %q -> %q", inLower, outLower)
	}
}

// TestInsertNullBytesBasic 验证在指定位置插入 NUL。
func TestInsertNullBytesBasic(t *testing.T) {
	out := InsertNullBytes("SELECT", []int{3})
	if out != "SEL\x00ECT" {
		t.Errorf("InsertNullBytes = %q, want %q", out, "SEL\x00ECT")
	}
}

// TestInsertNullBytesMultiple 验证多个位置插入。
func TestInsertNullBytesMultiple(t *testing.T) {
	out := InsertNullBytes("AB", []int{0, 1, 2})
	if out != "\x00A\x00B\x00" {
		t.Errorf("InsertNullBytes = %q, want %q", out, "\x00A\x00B\x00")
	}
}

// TestInsertNullBytesOutOfBounds 验证越界位置被忽略。
func TestInsertNullBytesOutOfBounds(t *testing.T) {
	out := InsertNullBytes("ABC", []int{-1, 100})
	if out != "ABC" {
		t.Errorf("InsertNullBytes = %q, want %q", out, "ABC")
	}
}

// TestInsertNullBytesEmpty 验证空输入保持空。
func TestInsertNullBytesEmpty(t *testing.T) {
	if out := InsertNullBytes("", []int{0}); out != "" {
		t.Errorf("InsertNullBytes(\"\", ...) = %q, want empty", out)
	}
	if out := InsertNullBytes("ABC", nil); out != "ABC" {
		t.Errorf("InsertNullBytes(\"ABC\", nil) = %q, want \"ABC\"", out)
	}
}

// TestInsertCommentDefault 验证默认注释 /**/。
func TestInsertCommentDefault(t *testing.T) {
	out := InsertComment("UNION SELECT", "")
	// 每个 token 中间应插入 /**/。
	if !strings.Contains(out, "/**/") {
		t.Errorf("InsertComment should insert /**/, got %q", out)
	}
	// token 顺序应保持(中间被插入注释但顺序不变)。
	if !strings.Contains(out, "UN") || !strings.Contains(out, "ION") {
		t.Errorf("InsertComment broke token: %q", out)
	}
}

// TestInsertCommentCustom 验证自定义注释。
func TestInsertCommentCustom(t *testing.T) {
	out := InsertComment("AB", "--")
	if out != "A--B" {
		t.Errorf("InsertComment(\"AB\", \"--\") = %q, want %q", out, "A--B")
	}
}

// TestInsertCommentShortToken 验证短 token 不被插入。
func TestInsertCommentShortToken(t *testing.T) {
	out := InsertComment("A BC", "")
	// "A" 太短(单字节)不插入,"BC" 中间插入 /**/。
	if !strings.HasSuffix(out, "B/**/C") {
		t.Errorf("InsertComment short token handling wrong: %q", out)
	}
}

// TestReplaceKeyword 验证关键字替换。
func TestReplaceKeyword(t *testing.T) {
	out := ReplaceKeyword("SELECT * FROM users", "SELECT", "SEL/**/ECT")
	if out != "SEL/**/ECT * FROM users" {
		t.Errorf("ReplaceKeyword = %q", out)
	}
	// 多次出现都被替换。
	out2 := ReplaceKeyword("a a a", "a", "b")
	if out2 != "b b b" {
		t.Errorf("ReplaceKeyword multi = %q, want %q", out2, "b b b")
	}
}

// TestReplaceKeywordEmptyOld 验证空 old 返回原串。
func TestReplaceKeywordEmptyOld(t *testing.T) {
	if out := ReplaceKeyword("ABC", "", "X"); out != "ABC" {
		t.Errorf("ReplaceKeyword(\"\", ...) = %q, want ABC", out)
	}
}

// TestSplitPayload 验证按 rune 切分。
func TestSplitPayload(t *testing.T) {
	out := SplitPayload("ABCDEF", 3)
	if len(out) != 3 {
		t.Errorf("SplitPayload len = %d, want 3", len(out))
	}
	if out[0]+out[1]+out[2] != "ABCDEF" {
		t.Errorf("SplitPayload concatenation = %q, want ABCDEF", out[0]+out[1]+out[2])
	}
}

// TestSplitPayloadUneven 验证不等长切分。
func TestSplitPayloadUneven(t *testing.T) {
	out := SplitPayload("ABCDE", 2)
	if len(out) != 2 {
		t.Errorf("SplitPayload len = %d, want 2", len(out))
	}
	if out[0]+out[1] != "ABCDE" {
		t.Errorf("SplitPayload concatenation = %q, want ABCDE", out[0]+out[1])
	}
}

// TestSplitPayloadChunksZero 验证 chunks<=0 时按 1 处理。
func TestSplitPayloadChunksZero(t *testing.T) {
	out := SplitPayload("ABC", 0)
	if len(out) != 1 || out[0] != "ABC" {
		t.Errorf("SplitPayload(0) = %v, want [ABC]", out)
	}
	out = SplitPayload("ABC", -1)
	if len(out) != 1 || out[0] != "ABC" {
		t.Errorf("SplitPayload(-1) = %v, want [ABC]", out)
	}
}

// TestSplitPayloadUnicode 验证按 rune 处理多字节字符。
func TestSplitPayloadUnicode(t *testing.T) {
	out := SplitPayload("你好世界", 2)
	if len(out) != 2 {
		t.Errorf("SplitPayload unicode len = %d, want 2", len(out))
	}
	if out[0]+out[1] != "你好世界" {
		t.Errorf("SplitPayload unicode concat = %q, want 你好世界", out[0]+out[1])
	}
}

// TestToUnicodeEscapeASCII 验证可打印 ASCII 保持原样。
func TestToUnicodeEscapeASCII(t *testing.T) {
	out := ToUnicodeEscape("ABC123")
	if out != "ABC123" {
		t.Errorf("ToUnicodeEscape(ABC123) = %q, want ABC123", out)
	}
}

// TestToUnicodeEscapeNonASCII 验证非 ASCII 字符被转义。
func TestToUnicodeEscapeNonASCII(t *testing.T) {
	// '中' 的 Unicode 是 U+4E2D
	out := ToUnicodeEscape("中")
	if out != "\\u4e2d" {
		t.Errorf("ToUnicodeEscape(中) = %q, want \\u4e2d", out)
	}
}

// TestToUnicodeEscapeControlChar 验证控制字符被转义。
func TestToUnicodeEscapeControlChar(t *testing.T) {
	out := ToUnicodeEscape("\n")
	if out != "\\u000a" {
		t.Errorf("ToUnicodeEscape(newline) = %q, want \\u000a", out)
	}
}

// TestFromUnicodeEscapeBasic 验证基本解码。
func TestFromUnicodeEscapeBasic(t *testing.T) {
	out := FromUnicodeEscape("\\u4e2d")
	if out != "中" {
		t.Errorf("FromUnicodeEscape(\\u4e2d) = %q, want 中", out)
	}
}

// TestFromUnicodeEscapeMixed 验证混合 ASCII 与转义。
func TestFromUnicodeEscapeMixed(t *testing.T) {
	out := FromUnicodeEscape("ABC\\u4e2d")
	if out != "ABC中" {
		t.Errorf("FromUnicodeEscape(ABC\\u4e2d) = %q, want ABC中", out)
	}
}

// TestFromUnicodeEscapeInvalid 验证非法转义原样保留。
func TestFromUnicodeEscapeInvalid(t *testing.T) {
	out := FromUnicodeEscape("\\uXYZ")
	// 非法十六进制,应保留原串。
	if !strings.Contains(out, "\\uXYZ") {
		t.Errorf("FromUnicodeEscape(invalid) = %q, should preserve \\uXYZ", out)
	}
}

// TestUnicodeEscapeRoundTrip 验证编码后再解码还原。
func TestUnicodeEscapeRoundTrip(t *testing.T) {
	cases := []string{
		"hello world",
		"你好,世界!",
		"<script>alert(1)</script>",
		"测试 Test 123 mixed",
	}
	for _, c := range cases {
		encoded := ToUnicodeEscape(c)
		decoded := FromUnicodeEscape(encoded)
		if decoded != c {
			t.Errorf("round trip failed: %q -> %q -> %q", c, encoded, decoded)
		}
	}
}

// TestUnicodeEscapeSurrogatePair 验证 BMP 外字符的 surrogate pair 编解码。
func TestUnicodeEscapeSurrogatePair(t *testing.T) {
	// U+1F600 (😀)
	in := "😀"
	encoded := ToUnicodeEscape(in)
	if !strings.Contains(encoded, "\\ud83d") {
		t.Errorf("ToUnicodeEscape(BMP+) should produce surrogate pair, got %q", encoded)
	}
	decoded := FromUnicodeEscape(encoded)
	if decoded != in {
		t.Errorf("round trip failed for BMP+: %q -> %q -> %q", in, encoded, decoded)
	}
}
