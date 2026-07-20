package utils

import (
	"crypto/sha1"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMD5(t *testing.T) {
	assert.Equal(t, "d41d8cd98f00b204e9800998ecf8427e", MD5(""))
	assert.Equal(t, "098f6bcd4621d373cade4e832627b4f6", MD5("test"))
	assert.Equal(t, "e10adc3949ba59abbe56e057f20f883e", MD5("123456"))
	assert.Equal(t, "5d41402abc4b2a76b9719d911017c592", MD5("hello"))
}

func TestSHA1(t *testing.T) {
	h := sha1.Sum([]byte("test"))
	assert.Equal(t, hex.EncodeToString(h[:]), SHA1("test"))

	assert.Equal(t, "da39a3ee5e6b4b0d3255bfef95601890afd80709", SHA1(""))
	assert.Equal(t, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", SHA1("test"))
}

func TestBase64EncodeDecode(t *testing.T) {
	cases := []string{
		"",
		"hello",
		"test123",
		"你好，世界！",
		"binary\x00\x01\x02data",
	}
	for _, c := range cases {
		encoded := Base64Encode(c)
		decoded, err := Base64Decode(encoded)
		assert.NoError(t, err)
		assert.Equal(t, c, decoded, "roundtrip failed for: %s", c)
	}
}

func TestURLEncodeDecode(t *testing.T) {
	cases := []string{
		"hello world",
		"<script>alert(1)</script>",
		"key=value&foo=bar",
		"中文测试",
		"%20+&",
	}
	for _, c := range cases {
		encoded := URLEncode(c)
		decoded, err := URLDecode(encoded)
		assert.NoError(t, err)
		assert.Equal(t, c, decoded, "roundtrip failed for: %s", c)
	}
}

func TestBase64DecodeInvalid(t *testing.T) {
	_, err := Base64Decode("!!!invalid base64!!!")
	assert.Error(t, err)
}
