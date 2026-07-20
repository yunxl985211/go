package discovery

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBase64_Roundtrip(t *testing.T) {
	cases := []string{"", "hello", "test123", "你好", "binary\x00\x01"}
	for _, c := range cases {
		encoded := Base64Encode(c)
		decoded, err := Base64Decode(encoded)
		assert.NoError(t, err)
		assert.Equal(t, c, decoded)
	}
}

func TestBase64URL_Roundtrip(t *testing.T) {
	encoded := Base64URLEncode("hello world?=")
	decoded, err := Base64URLDecode(encoded)
	assert.NoError(t, err)
	assert.Equal(t, "hello world?=", decoded)
}

func TestBase64Raw_Roundtrip(t *testing.T) {
	encoded := Base64RawEncode("hello")
	decoded, err := Base64RawDecode(encoded)
	assert.NoError(t, err)
	assert.Equal(t, "hello", decoded)
}

func TestMD5_KnownValues(t *testing.T) {
	assert.Equal(t, "d41d8cd98f00b204e9800998ecf8427e", MD5(""))
	assert.Equal(t, "098f6bcd4621d373cade4e832627b4f6", MD5("test"))
	assert.Equal(t, "e10adc3949ba59abbe56e057f20f883e", MD5("123456"))
}

func TestHTML_EscapeUnescape(t *testing.T) {
	original := `<script>alert("xss")</script>`
	escaped := HTMLEscape(original)
	assert.Contains(t, escaped, "&lt;script&gt;")
	decoded := HTMLUnescape(escaped)
	assert.Equal(t, original, decoded)
}

func TestHTML_StripTags(t *testing.T) {
	html := `<div>Hello <b>World</b></div>`
	text := StripHTMLTags(html)
	assert.Equal(t, "Hello World", text)
}

func TestUnicode_EncodeDecode(t *testing.T) {
	original := "你好hello"
	encoded := UnicodeEncode(original)
	// ASCII 字符不变
	assert.Contains(t, encoded, "hello")
	// 中文字符被转义
	assert.Contains(t, encoded, `\u`)

	decoded := UnicodeDecode(encoded)
	assert.Equal(t, original, decoded)
}

func TestUnicode_EncodeAll(t *testing.T) {
	encoded := UnicodeEncodeAll("AB")
	assert.Contains(t, encoded, `\u0041`)
	assert.Contains(t, encoded, `\u0042`)
}

func TestUnicode_DecodeMixed(t *testing.T) {
	encoded := `\u0048\u0065\u006c\u006c\u006f`
	decoded := UnicodeDecodeMixed(encoded)
	assert.Equal(t, "Hello", decoded)
}

func TestURL_Roundtrip(t *testing.T) {
	cases := []string{"hello world", "<script>", "key=value&foo=bar", "中文"}
	for _, c := range cases {
		encoded := URLEncode(c)
		decoded, err := URLDecode(encoded)
		assert.NoError(t, err)
		assert.Equal(t, c, decoded)
	}
}

func TestURL_DoubleEncode(t *testing.T) {
	encoded := DoubleURLEncode("<")
	// 双重编码后应包含 %25
	assert.Contains(t, encoded, "%25")
	decoded1, _ := URLDecode(encoded)
	decoded2, _ := URLDecode(decoded1)
	assert.Equal(t, "<", decoded2)
}

func TestURL_HexEncode(t *testing.T) {
	hex := HexURLEncode("AB")
	assert.Equal(t, "%41%42", hex)
}

func TestURL_JoinURL(t *testing.T) {
	assert.Equal(t, "http://example.com/path", JoinURL("http://example.com", "path"))
	assert.Equal(t, "http://example.com/path", JoinURL("http://example.com", "/path"))
}

func TestAsllcs_RegisterAndGet(t *testing.T) {
	r := NewCodecRegistry()
	c, err := r.Get("url")
	assert.NoError(t, err)
	assert.Equal(t, "url", c.Name())

	_, err = r.Get("nonexistent")
	assert.Error(t, err)
}

func TestAsllcs_EncodeDecode(t *testing.T) {
	encoded, err := Encode("base64", "hello")
	assert.NoError(t, err)
	assert.Equal(t, "aGVsbG8=", encoded)

	decoded, err := Decode("base64", encoded)
	assert.NoError(t, err)
	assert.Equal(t, "hello", decoded)
}

func TestAsllcs_Names(t *testing.T) {
	r := NewCodecRegistry()
	names := r.Names()
	assert.Contains(t, names, "url")
	assert.Contains(t, names, "base64")
	assert.Contains(t, names, "unicode")
	assert.Contains(t, names, "html")
}

func TestAsllcs_MD5OneWay(t *testing.T) {
	encoded, err := Encode("md5", "test")
	assert.NoError(t, err)
	assert.Equal(t, "098f6bcd4621d373cade4e832627b4f6", encoded)

	_, err = Decode("md5", encoded)
	assert.Error(t, err)
}

func TestPassword_Generate(t *testing.T) {
	opts := DefaultPasswordOptions()
	pwd, err := Generate(opts)
	assert.NoError(t, err)
	assert.Len(t, pwd, 12)
}

func TestPassword_GenerateWithSpecial(t *testing.T) {
	opts := PasswordOptions{
		Length: 20, Lowercase: true, Uppercase: true,
		Digits: true, Special: true,
	}
	pwd, err := Generate(opts)
	assert.NoError(t, err)
	assert.Len(t, pwd, 20)
}

func TestPassword_GenerateNoSimilar(t *testing.T) {
	opts := PasswordOptions{
		Length: 50, Lowercase: true, Uppercase: true,
		Digits: true, NoSimilar: true,
	}
	pwd, err := Generate(opts)
	assert.NoError(t, err)
	assert.NotContains(t, pwd, "l")
	assert.NotContains(t, pwd, "I")
	assert.NotContains(t, pwd, "O")
	assert.NotContains(t, pwd, "0")
	assert.NotContains(t, pwd, "1")
}

func TestPassword_GenerateInvalid(t *testing.T) {
	_, err := Generate(PasswordOptions{Length: 0})
	assert.Error(t, err)

	_, err = Generate(PasswordOptions{Length: 10}) // 无字符集
	assert.Error(t, err)
}

func TestPassword_GenerateBatch(t *testing.T) {
	pwds, err := GenerateBatch(5, DefaultPasswordOptions())
	assert.NoError(t, err)
	assert.Len(t, pwds, 5)
	// 检查唯一性
	seen := make(map[string]bool)
	for _, p := range pwds {
		assert.False(t, seen[p], "duplicate password generated")
		seen[p] = true
	}
}

func TestPassword_Mutate(t *testing.T) {
	variants := Mutate("password", 5)
	assert.Contains(t, variants, "password")
	assert.True(t, len(variants) >= 5)
	for _, v := range variants {
		assert.True(t, strings.HasPrefix(v, "password"))
	}
}
