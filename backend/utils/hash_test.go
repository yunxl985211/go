package utils

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"strings"
	"testing"
)

// TestMD5 验证 MD5 与已知向量一致。
func TestMD5(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "d41d8cd98f00b204e9800998ecf8427e"},
		{"abc", "900150983cd24fb0d6963f7d28e17f72"},
		{"The quick brown fox jumps over the lazy dog", "9e107d9d372bb6826bd81d3542a419d6"},
	}
	for _, c := range cases {
		got := MD5([]byte(c.in))
		if got != c.want {
			t.Errorf("MD5(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// 长度应为 32。
	if len(MD5([]byte("x"))) != 32 {
		t.Errorf("MD5 length = %d, want 32", len(MD5([]byte("x"))))
	}
}

// TestSHA1 验证 SHA1 与已知向量一致。
func TestSHA1(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
		{"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{"The quick brown fox jumps over the lazy dog", "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"},
	}
	for _, c := range cases {
		got := SHA1([]byte(c.in))
		if got != c.want {
			t.Errorf("SHA1(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if len(SHA1([]byte("x"))) != 40 {
		t.Errorf("SHA1 length = %d, want 40", len(SHA1([]byte("x"))))
	}
}

// TestSHA256 验证 SHA256 与已知向量一致。
func TestSHA256(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
	}
	for _, c := range cases {
		got := SHA256([]byte(c.in))
		if got != c.want {
			t.Errorf("SHA256(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if len(SHA256([]byte("x"))) != 64 {
		t.Errorf("SHA256 length = %d, want 64", len(SHA256([]byte("x"))))
	}
}

// TestSHA512 验证 SHA512 长度与已知向量一致。
func TestSHA512(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"},
		{"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
	}
	for _, c := range cases {
		got := SHA512([]byte(c.in))
		if got != c.want {
			t.Errorf("SHA512(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if len(SHA512([]byte("x"))) != 128 {
		t.Errorf("SHA512 length = %d, want 128", len(SHA512([]byte("x"))))
	}
}

// TestCRC32 验证 CRC32(IEEE) 与 stdlib 一致。
func TestCRC32(t *testing.T) {
	cases := []string{"", "abc", "hello world", "The quick brown fox"}
	for _, c := range cases {
		got := CRC32([]byte(c))
		want := crc32.ChecksumIEEE([]byte(c))
		if got != want {
			t.Errorf("CRC32(%q) = %d, want %d", c, got, want)
		}
	}
}

// TestHMACSHA256 验证 HMAC-SHA256 与 stdlib 一致。
func TestHMACSHA256(t *testing.T) {
	key := []byte("secret")
	data := []byte("the quick brown fox")
	got := HMACSHA256(key, data)

	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	want := mac.Sum(nil)

	if hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Errorf("HMACSHA256 = %x, want %x", got, want)
	}
	// 长度应为 32 字节(SHA256 输出)。
	if len(got) != 32 {
		t.Errorf("HMACSHA256 length = %d, want 32", len(got))
	}
}

// TestHMACSHA256EmptyKey 验证空密钥也能正常计算(不应 panic)。
func TestHMACSHA256EmptyKey(t *testing.T) {
	out := HMACSHA256(nil, []byte("data"))
	if len(out) != 32 {
		t.Errorf("HMACSHA256(nil key) length = %d, want 32", len(out))
	}
}

// TestHashLowercase 验证所有十六进制哈希输出均为小写。
func TestHashLowercase(t *testing.T) {
	data := []byte("Mixed Case Test 123")
	for _, h := range []string{MD5(data), SHA1(data), SHA256(data), SHA512(data)} {
		if h != strings.ToLower(h) {
			t.Errorf("hash output not lowercase: %s", h)
		}
	}
}
