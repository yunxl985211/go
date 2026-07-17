package utils

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
)

// URLEncode 对字符串进行 URL 编码。
func URLEncode(s string) string {
	return url.QueryEscape(s)
}

// URLDecode 对字符串进行 URL 解码。
func URLDecode(s string) string {
	out, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return out
}

// Base64Encode 编码。
func Base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// Base64Decode 解码。
func Base64Decode(s string) string {
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return s
	}
	return string(out)
}

// MD5 返回十六进制 MD5。
func MD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SHA1 返回十六进制 SHA1。
func SHA1(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SHA256 返回十六进制 SHA256。
func SHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HTMLEntityEncode 把 < > & " ' 转为 HTML 实体（用于 WAF 绕过变体之一）。
func HTMLEntityEncode(s string) string {
	r := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
		"&", "&amp;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return r.Replace(s)
}

// MultiEncode 多重编码混淆：依次应用指定编码类型链。
// types 取自 WAF 配置：url / unicode / html-entity / base64
func MultiEncode(s string, types []string) string {
	for _, t := range types {
		switch t {
		case "url":
			s = URLEncode(s)
		case "html-entity":
			s = HTMLEntityEncode(s)
		case "base64":
			s = Base64Encode(s)
		case "unicode":
			s = unicodeEscape(s)
		}
	}
	return s
}

// unicodeEscape 把 ASCII 可打印字符转为 \u00XX 形式（WAF 绕过变体）。
func unicodeEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c < 128 {
			b.WriteString("\\u00")
			b.WriteString(hex.EncodeToString([]byte{byte(c)}))
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}
