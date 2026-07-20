// Package utils: crypto.go 提供 MD5、SHA1、Base64、URL 编解码等加密哈希工具。
package utils

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
)

// MD5 计算字符串的 MD5 哈希
func MD5(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// SHA1 计算字符串的 SHA1 哈希
func SHA1(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// Base64Encode 进行 Base64 编码
func Base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// Base64Decode 进行 Base64 解码
func Base64Decode(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// URLEncode 进行 URL 编码（query component 形式）
func URLEncode(s string) string {
	return url.QueryEscape(s)
}

// URLDecode 进行 URL 解码
func URLDecode(s string) (string, error) {
	out, err := url.QueryUnescape(s)
	if err != nil {
		return "", err
	}
	return out, nil
}

// HTMLEscape 进行 HTML 实体转义
func HTMLEscape(s string) string {
	return htmlEscapeImpl(s)
}

// HTMLUnescape 进行 HTML 实体反转义
func HTMLUnescape(s string) string {
	return htmlUnescapeImpl(s)
}

// 内部实现，避免与 html.go 重名（html.go 中提供更完整的实现）
func htmlEscapeImpl(s string) string {
	out := make([]byte, 0, len(s)*2)
	for _, c := range []byte(s) {
		switch c {
		case '<':
			out = append(out, []byte("&lt;")...)
		case '>':
			out = append(out, []byte("&gt;")...)
		case '&':
			out = append(out, []byte("&amp;")...)
		case '"':
			out = append(out, []byte("&quot;")...)
		case '\'':
			out = append(out, []byte("&#39;")...)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

func htmlUnescapeImpl(s string) string {
	// 简化版反转义
	repl := []struct {
		from, to string
	}{
		{"&lt;", "<"},
		{"&gt;", ">"},
		{"&amp;", "&"},
		{"&quot;", "\""},
		{"&#39;", "'"},
		{"&#x27;", "'"},
		{"&#x2F;", "/"},
	}
	for _, r := range repl {
		s = strings.ReplaceAll(s, r.from, r.to)
	}
	return s
}
