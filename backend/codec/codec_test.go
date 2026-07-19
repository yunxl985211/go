// codec_test.go 提供 codec 包的单元测试,覆盖每个编解码器的往返一致性、
// 链式编解码与 AutoDetect。
package codec

import (
	"bytes"
	"strings"
	"testing"

	"shadowless/backend/types"
)

// roundTrip 测试编解码器 c 对 input 的 Encode->Decode 往返还原。
func roundTrip(t *testing.T, name string, input []byte) {
	t.Helper()
	c, ok := Get(name)
	if !ok {
		t.Fatalf("codec %q not registered", name)
	}
	enc, err := c.Encode(input)
	if err != nil {
		t.Fatalf("codec %s Encode(%q) error: %v", name, input, err)
	}
	dec, err := c.Decode(enc)
	if err != nil {
		t.Fatalf("codec %s Decode error: %v", name, err)
	}
	if !bytes.Equal(dec, input) {
		t.Errorf("codec %s round-trip mismatch: input=%q enc=%q dec=%q", name, input, enc, dec)
	}
}

// mustGet 测试辅助: 按名称取编解码器,缺失则 Fatal。
func mustGet(t *testing.T, name string) Codec {
	t.Helper()
	c, ok := Get(name)
	if !ok {
		t.Fatalf("codec %q not registered", name)
	}
	return c
}

// encode 测试辅助: 按名称取编解码器并编码。
func encode(t *testing.T, name string, input []byte) []byte {
	t.Helper()
	c := mustGet(t, name)
	out, err := c.Encode(input)
	if err != nil {
		t.Fatalf("codec %s Encode(%q) error: %v", name, input, err)
	}
	return out
}

// roundTripParams 测试 Parameterized 编解码器的带参往返。
func roundTripParams(t *testing.T, name string, input []byte, params map[string]interface{}) {
	t.Helper()
	c, ok := Get(name)
	if !ok {
		t.Fatalf("codec %q not registered", name)
	}
	p, ok := c.(Parameterized)
	if !ok {
		t.Fatalf("codec %s does not implement Parameterized", name)
	}
	enc, err := p.EncodeWithParams(input, params)
	if err != nil {
		t.Fatalf("codec %s EncodeWithParams error: %v", name, err)
	}
	dec, err := p.DecodeWithParams(enc, params)
	if err != nil {
		t.Fatalf("codec %s DecodeWithParams error: %v", name, err)
	}
	if !bytes.Equal(dec, input) {
		t.Errorf("codec %s round-trip mismatch: input=%q enc=%q dec=%q", name, input, enc, dec)
	}
}

// TestRegistryRegistration 验证所有 25 个编解码器均已注册。
func TestRegistryRegistration(t *testing.T) {
	expected := []string{
		"base64", "base64url", "base32", "base16", "base58", "base85",
		"ascii85", "base91",
		"url", "hex", "html_entity", "javascript_escape", "unicode_escape",
		"quoted_printable", "punycode", "utf16",
		"gzip", "deflate", "zlib", "brotli",
		"xor", "rot13", "rot47", "caesar", "morse",
	}
	got := List()
	for _, name := range expected {
		found := false
		for _, g := range got {
			if g == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("codec %q not registered; got list: %v", name, got)
		}
	}
	if len(got) < len(expected) {
		t.Errorf("expected at least %d codecs, got %d", len(expected), len(got))
	}
}

// TestBase64RoundTrip 测试 Base64 编解码往返。
func TestBase64RoundTrip(t *testing.T) {
	roundTrip(t, "base64", []byte("Hello, World!"))
	roundTrip(t, "base64", []byte(""))
	roundTrip(t, "base64", []byte("A"))
	roundTrip(t, "base64", []byte("AB"))
	roundTrip(t, "base64", []byte("ABC"))
	roundTrip(t, "base64", []byte{0, 1, 2, 3, 0xff, 0xfe})
}

// TestBase64Known 验证 Base64 已知向量。
func TestBase64Known(t *testing.T) {
	c, _ := Get("base64")
	enc, _ := c.Encode([]byte("Man"))
	if string(enc) != "TWFu" {
		t.Errorf("base64(Man) = %s, want TWFu", enc)
	}
}

// TestBase64URLRoundTrip 测试 URL safe Base64 往返。
func TestBase64URLRoundTrip(t *testing.T) {
	roundTrip(t, "base64url", []byte("Hello, World!"))
	roundTrip(t, "base64url", []byte{0xfb, 0xff, 0xbf})
	// 验证不含 + / 字符。
	c, _ := Get("base64url")
	enc, _ := c.Encode([]byte{0xfb, 0xff, 0xbf})
	if bytes.Contains(enc, []byte("+")) || bytes.Contains(enc, []byte("/")) {
		t.Errorf("base64url should not contain + or /: %s", enc)
	}
}

// TestBase32RoundTrip 测试 Base32 往返。
func TestBase32RoundTrip(t *testing.T) {
	roundTrip(t, "base32", []byte("Hello, World!"))
	roundTrip(t, "base32", []byte(""))
	roundTrip(t, "base32", []byte{0xff, 0x01, 0x02})
}

// TestBase16RoundTrip 测试 Base16 往返。
func TestBase16RoundTrip(t *testing.T) {
	roundTrip(t, "base16", []byte("Hello, World!"))
	roundTrip(t, "base16", []byte(""))
}

// TestBase16Uppercase 验证 Base16 输出大写。
func TestBase16Uppercase(t *testing.T) {
	c, _ := Get("base16")
	enc, _ := c.Encode([]byte{0xff, 0xab, 0xcd})
	if string(enc) != "FFABCD" {
		t.Errorf("base16 = %s, want FFABCD", enc)
	}
}

// TestHexRoundTrip 测试 hex 往返。
func TestHexRoundTrip(t *testing.T) {
	roundTrip(t, "hex", []byte("Hello, World!"))
	roundTrip(t, "hex", []byte(""))
}

// TestHexLowercase 验证 hex 输出小写。
func TestHexLowercase(t *testing.T) {
	c, _ := Get("hex")
	enc, _ := c.Encode([]byte{0xff, 0xab, 0xcd})
	if string(enc) != "ffabcd" {
		t.Errorf("hex = %s, want ffabcd", enc)
	}
}

// TestBase58RoundTrip 测试 Base58 往返。
func TestBase58RoundTrip(t *testing.T) {
	roundTrip(t, "base58", []byte("Hello, World!"))
	roundTrip(t, "base58", []byte(""))
	roundTrip(t, "base58", []byte{0, 0, 0, 1, 2, 3}) // 前导零
}

// TestBase58Known 验证 Base58 已知向量。
func TestBase58Known(t *testing.T) {
	c, _ := Get("base58")
	enc, _ := c.Encode([]byte("hello"))
	// "hello" -> base58 = "Cn8eVZg"
	if string(enc) != "Cn8eVZg" {
		t.Errorf("base58(hello) = %s, want Cn8eVZg", enc)
	}
}

// TestBase85RoundTrip 测试 Base85 往返。
func TestBase85RoundTrip(t *testing.T) {
	roundTrip(t, "base85", []byte("Hello, World!"))
	roundTrip(t, "base85", []byte(""))
	roundTrip(t, "base85", []byte{0x00, 0x01, 0x02, 0x03})
}

// TestASCII85RoundTrip 测试 ASCII85 往返。
func TestASCII85RoundTrip(t *testing.T) {
	roundTrip(t, "ascii85", []byte("Hello, World!"))
	roundTrip(t, "ascii85", []byte(""))
	roundTrip(t, "ascii85", []byte("Man "))
}

// TestBase91RoundTrip 测试 basE91 往返。
func TestBase91RoundTrip(t *testing.T) {
	roundTrip(t, "base91", []byte("Hello, World!"))
	roundTrip(t, "base91", []byte(""))
	roundTrip(t, "base91", []byte{0x00, 0x01, 0x02, 0x03, 0xff, 0xfe})
}

// TestURLRoundTrip 测试 URL 编解码往返。
func TestURLRoundTrip(t *testing.T) {
	roundTrip(t, "url", []byte("hello world"))
	roundTrip(t, "url", []byte("a+b=c&d/e"))
	roundTrip(t, "url", []byte("<script>alert(1)</script>"))
	roundTrip(t, "url", []byte(""))
}

// TestHTMLEntityRoundTrip 测试 HTML 实体编解码往返。
func TestHTMLEntityRoundTrip(t *testing.T) {
	roundTrip(t, "html_entity", []byte("<script>alert(1)</script>"))
	roundTrip(t, "html_entity", []byte("a&b=c"))
}

// TestJavaScriptEscapeRoundTrip 测试 JavaScript 转义往返。
func TestJavaScriptEscapeRoundTrip(t *testing.T) {
	roundTrip(t, "javascript_escape", []byte("hello\nworld\t!"))
	roundTrip(t, "javascript_escape", []byte("中文测试"))
	roundTrip(t, "javascript_escape", []byte("a\"b'c\\d"))
	roundTrip(t, "javascript_escape", []byte{0x00, 0x01, 0x02, 0xff})
}

// TestUnicodeEscapeRoundTrip 测试 Unicode 转义往返。
func TestUnicodeEscapeRoundTrip(t *testing.T) {
	roundTrip(t, "unicode_escape", []byte("中文测试"))
	roundTrip(t, "unicode_escape", []byte("hello\x01world"))
	roundTrip(t, "unicode_escape", []byte("emoji😀test"))
}

// TestQuotedPrintableRoundTrip 测试 Quoted-Printable 往返。
func TestQuotedPrintableRoundTrip(t *testing.T) {
	roundTrip(t, "quoted_printable", []byte("Hello, World!"))
	roundTrip(t, "quoted_printable", []byte("中文测试"))
	roundTrip(t, "quoted_printable", []byte{0xff, 0x00, 0x01})
}

// TestPunycodeRoundTrip 测试 Punycode 往返。
func TestPunycodeRoundTrip(t *testing.T) {
	roundTrip(t, "punycode", []byte("Bücher"))
	roundTrip(t, "punycode", []byte("münchen"))
	roundTrip(t, "punycode", []byte("hello"))
	roundTrip(t, "punycode", []byte("中文"))
}

// TestPunycodeKnown 验证 Punycode 已知向量("Bücher" -> "Bcher-kva")。
func TestPunycodeKnown(t *testing.T) {
	c, _ := Get("punycode")
	enc, _ := c.Encode([]byte("Bücher"))
	if string(enc) != "Bcher-kva" {
		t.Errorf("punycode(Bücher) = %s, want Bcher-kva", enc)
	}
}

// TestUTF16RoundTrip 测试 UTF-16 往返。
func TestUTF16RoundTrip(t *testing.T) {
	roundTrip(t, "utf16", []byte("Hello, World!"))
	roundTrip(t, "utf16", []byte("中文测试"))
	roundTrip(t, "utf16", []byte("emoji😀test"))
}

// TestUTF16BOM 验证 UTF-16 输出带 BOM。
func TestUTF16BOM(t *testing.T) {
	c, _ := Get("utf16")
	enc, _ := c.Encode([]byte("AB"))
	if len(enc) < 2 || enc[0] != 0xfe || enc[1] != 0xff {
		t.Errorf("utf16 output should start with BOM 0xFE 0xFF: % x", enc)
	}
}

// TestGzipRoundTrip 测试 Gzip 往返。
func TestGzipRoundTrip(t *testing.T) {
	roundTrip(t, "gzip", []byte("Hello, World! Hello, World! Hello, World!"))
	roundTrip(t, "gzip", []byte(strings.Repeat("abcdefgh", 100)))
}

// TestDeflateRoundTrip 测试 Deflate 往返。
func TestDeflateRoundTrip(t *testing.T) {
	roundTrip(t, "deflate", []byte("Hello, World! Hello, World! Hello, World!"))
	roundTrip(t, "deflate", []byte(strings.Repeat("abcdefgh", 100)))
}

// TestZlibRoundTrip 测试 Zlib 往返。
func TestZlibRoundTrip(t *testing.T) {
	roundTrip(t, "zlib", []byte("Hello, World! Hello, World! Hello, World!"))
	roundTrip(t, "zlib", []byte(strings.Repeat("abcdefgh", 100)))
}

// TestBrotliRoundTrip 测试 Brotli 往返。
func TestBrotliRoundTrip(t *testing.T) {
	roundTrip(t, "brotli", []byte("Hello, World! Hello, World! Hello, World!"))
	roundTrip(t, "brotli", []byte(strings.Repeat("abcdefgh", 100)))
}

// TestXORRoundTrip 测试 XOR 默认密钥往返。
func TestXORRoundTrip(t *testing.T) {
	roundTrip(t, "xor", []byte("Hello, World!"))
	roundTrip(t, "xor", []byte{0x00, 0x01, 0x02, 0xff})
}

// TestXORWithParams 测试 XOR 带参往返。
func TestXORWithParams(t *testing.T) {
	roundTripParams(t, "xor", []byte("Hello, World!"), map[string]interface{}{"key": "K"})
	roundTripParams(t, "xor", []byte{0x00, 0x01, 0x02, 0xff}, map[string]interface{}{"key": 0x42})
	roundTripParams(t, "xor", []byte("test"), map[string]interface{}{"key": byte(0xab)})
}

// TestROT13RoundTrip 测试 ROT13 往返。
func TestROT13RoundTrip(t *testing.T) {
	roundTrip(t, "rot13", []byte("Hello, World!"))
	roundTrip(t, "rot13", []byte("Gur dhvpx oebja sbk whzcf bire gur ynml qbt."))
}

// TestROT47RoundTrip 测试 ROT47 往返。
func TestROT47RoundTrip(t *testing.T) {
	roundTrip(t, "rot47", []byte("Hello, World!"))
	roundTrip(t, "rot47", []byte("{@FCA6?r9:4?@E"))
}

// TestCaesarRoundTrip 测试 Caesar 默认位移往返。
func TestCaesarRoundTrip(t *testing.T) {
	roundTrip(t, "caesar", []byte("Hello, World!"))
	roundTrip(t, "caesar", []byte("xyz ABC"))
}

// TestCaesarWithParams 测试 Caesar 带参往返。
func TestCaesarWithParams(t *testing.T) {
	roundTripParams(t, "caesar", []byte("Hello, World!"), map[string]interface{}{"shift": 7})
	roundTripParams(t, "caesar", []byte("xyz ABC"), map[string]interface{}{"shift": -5})
	roundTripParams(t, "caesar", []byte("Attack at dawn"), map[string]interface{}{"shift": 13})
}

// TestMorseRoundTrip 测试 Morse 往返。
func TestMorseRoundTrip(t *testing.T) {
	roundTrip(t, "morse", []byte("HELLO WORLD"))
	roundTrip(t, "morse", []byte("SOS"))
	roundTrip(t, "morse", []byte("123"))
}

// TestMorseKnown 验证 Morse 已知向量。
func TestMorseKnown(t *testing.T) {
	c, _ := Get("morse")
	enc, _ := c.Encode([]byte("SOS"))
	if string(enc) != "... --- ..." {
		t.Errorf("morse(SOS) = %s, want '... --- ...'", enc)
	}
}

// TestEncodeChainRoundTrip 测试链式编解码往返。
func TestEncodeChainRoundTrip(t *testing.T) {
	chain := []types.CodecStep{
		{Name: "base64", Direction: "encode"},
		{Name: "url", Direction: "encode"},
	}
	input := []byte("Hello, World!")
	enc, err := EncodeChain(chain, input)
	if err != nil {
		t.Fatalf("EncodeChain error: %v", err)
	}
	dec, err := DecodeChain(chain, enc)
	if err != nil {
		t.Fatalf("DecodeChain error: %v", err)
	}
	if !bytes.Equal(dec, input) {
		t.Errorf("chain round-trip mismatch: input=%q dec=%q", input, dec)
	}
}

// TestEncodeChainTriple 测试三步链式编解码。
func TestEncodeChainTriple(t *testing.T) {
	chain := []types.CodecStep{
		{Name: "gzip", Direction: "encode"},
		{Name: "base64", Direction: "encode"},
		{Name: "hex", Direction: "encode"},
	}
	input := []byte(strings.Repeat("compress me!", 50))
	enc, err := EncodeChain(chain, input)
	if err != nil {
		t.Fatalf("EncodeChain error: %v", err)
	}
	dec, err := DecodeChain(chain, enc)
	if err != nil {
		t.Fatalf("DecodeChain error: %v", err)
	}
	if !bytes.Equal(dec, input) {
		t.Errorf("triple chain round-trip mismatch: input len=%d dec len=%d", len(input), len(dec))
	}
}

// TestEncodeChainWithParams 测试带参链式编解码。
func TestEncodeChainWithParams(t *testing.T) {
	chain := []types.CodecStep{
		{Name: "xor", Direction: "encode", Params: map[string]interface{}{"key": "K"}},
		{Name: "base64", Direction: "encode"},
	}
	input := []byte("Hello, World!")
	enc, err := EncodeChain(chain, input)
	if err != nil {
		t.Fatalf("EncodeChain error: %v", err)
	}
	dec, err := DecodeChain(chain, enc)
	if err != nil {
		t.Fatalf("DecodeChain error: %v", err)
	}
	if !bytes.Equal(dec, input) {
		t.Errorf("params chain round-trip mismatch: input=%q dec=%q", input, dec)
	}
}

// TestEncodeChainEmptyChain 测试空链返回错误。
func TestEncodeChainEmptyChain(t *testing.T) {
	_, err := EncodeChain(nil, []byte("x"))
	if err != ErrEmptyChain {
		t.Errorf("expected ErrEmptyChain, got %v", err)
	}
}

// TestEncodeChainCodecNotFound 测试链中未注册编解码器。
func TestEncodeChainCodecNotFound(t *testing.T) {
	chain := []types.CodecStep{{Name: "nonexistent", Direction: "encode"}}
	_, err := EncodeChain(chain, []byte("x"))
	if err == nil {
		t.Error("expected error for unknown codec")
	}
}

// TestAutoDetectBase64 测试 AutoDetect 识别 Base64。
func TestAutoDetectBase64(t *testing.T) {
	enc := encode(t, "base64", []byte("Hello, World! This is a test."))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 || chain[0].Name != "base64" {
		t.Errorf("AutoDetect base64 = %+v, want [base64]", chain)
	}
}

// TestAutoDetectHex 测试 AutoDetect 识别 Hex。
func TestAutoDetectHex(t *testing.T) {
	enc := encode(t, "hex", []byte("hello world"))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 {
		t.Errorf("AutoDetect hex returned %d steps, want 1", len(chain))
	}
	if chain[0].Name != "hex" && chain[0].Name != "base16" {
		t.Errorf("AutoDetect hex = %s, want hex or base16", chain[0].Name)
	}
}

// TestAutoDetectGzip 测试 AutoDetect 识别 Gzip 魔数。
func TestAutoDetectGzip(t *testing.T) {
	enc := encode(t, "gzip", []byte(strings.Repeat("compress me", 50)))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 || chain[0].Name != "gzip" {
		t.Errorf("AutoDetect gzip = %+v, want [gzip]", chain)
	}
}

// TestAutoDetectURL 测试 AutoDetect 识别 URL 编码。
func TestAutoDetectURL(t *testing.T) {
	enc := encode(t, "url", []byte("<script>alert(1)</script>"))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 || chain[0].Name != "url" {
		t.Errorf("AutoDetect url = %+v, want [url]", chain)
	}
}

// TestAutoDetectHTMLEntity 测试 AutoDetect 识别 HTML 实体。
func TestAutoDetectHTMLEntity(t *testing.T) {
	enc := encode(t, "html_entity", []byte("<script>alert(1)</script>"))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 || chain[0].Name != "html_entity" {
		t.Errorf("AutoDetect html_entity = %+v, want [html_entity]", chain)
	}
}

// TestAutoDetectZlib 测试 AutoDetect 识别 Zlib 魔数。
func TestAutoDetectZlib(t *testing.T) {
	enc := encode(t, "zlib", []byte(strings.Repeat("compress me", 50)))
	chain, err := AutoDetect(enc)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if len(chain) != 1 || chain[0].Name != "zlib" {
		t.Errorf("AutoDetect zlib = %+v, want [zlib]", chain)
	}
}

// TestAutoDetectEmpty 测试 AutoDetect 对空输入返回错误。
func TestAutoDetectEmpty(t *testing.T) {
	_, err := AutoDetect(nil)
	if err == nil {
		t.Error("expected error for empty input")
	}
}

// TestEmptyInputAllCodecs 测试所有编解码器对空输入的处理。
func TestEmptyInputAllCodecs(t *testing.T) {
	for _, name := range List() {
		c, ok := Get(name)
		if !ok {
			continue
		}
		enc, err := c.Encode(nil)
		if err != nil {
			t.Errorf("codec %s Encode(nil) error: %v", name, err)
			continue
		}
		if len(enc) != 0 {
			t.Errorf("codec %s Encode(nil) = %d bytes, want 0", name, len(enc))
			continue
		}
		dec, err := c.Decode(nil)
		if err != nil {
			t.Errorf("codec %s Decode(nil) error: %v", name, err)
			continue
		}
		if len(dec) != 0 {
			t.Errorf("codec %s Decode(nil) = %d bytes, want 0", name, len(dec))
		}
	}
}

// TestInvalidInput 测试部分编解码器对非法输入返回错误。
func TestInvalidInput(t *testing.T) {
	// Base64 非法字符。
	if _, err := mustGet(t, "base64").Decode([]byte("!!!invalid base64!!!")); err == nil {
		t.Error("base64 Decode should fail for invalid chars")
	}
	// Hex 长度为奇数。
	if _, err := mustGet(t, "hex").Decode([]byte("abc")); err == nil {
		t.Error("hex Decode should fail for odd length")
	}
	// Base58 非法字符。
	if _, err := mustGet(t, "base58").Decode([]byte("0OIl")); err == nil {
		t.Error("base58 Decode should fail for invalid chars 0/O/I/l")
	}
	// Gzip 非法流。
	if _, err := mustGet(t, "gzip").Decode([]byte("not a gzip stream")); err == nil {
		t.Error("gzip Decode should fail for non-gzip input")
	}
}
