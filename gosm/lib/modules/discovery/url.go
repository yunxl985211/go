// Package discovery: url.go 提供 URL 编解码，封装 lib/utils 并扩展。
package discovery

import (
	"fmt"
	"net/url"
	"strings"

	"gosm/lib/utils"
)

// URLEncode URL 编码（query component 形式）
func URLEncode(s string) string {
	return utils.URLEncode(s)
}

// URLDecode URL 解码
func URLDecode(s string) (string, error) {
	return utils.URLDecode(s)
}

// URLPathEncode 仅编码 URL 路径部分（保留 /）
func URLPathEncode(s string) string {
	return url.PathEscape(s)
}

// URLPathDecode 解码 URL 路径
func URLPathDecode(s string) (string, error) {
	return url.PathUnescape(s)
}

// DoubleURLEncode 双重 URL 编码（WAF 绕过常用）
func DoubleURLEncode(s string) string {
	return utils.URLEncode(utils.URLEncode(s))
}

// HexURLEncode 将字符串的每个字节转为 %XX 形式
func HexURLEncode(s string) string {
	var sb strings.Builder
	for _, c := range []byte(s) {
		sb.WriteString(fmt.Sprintf("%%%02X", c))
	}
	return sb.String()
}

// ParseURL 解析 URL
func ParseURL(rawURL string) (*url.URL, error) {
	return url.Parse(rawURL)
}

// JoinURL 拼接 base 和 path
func JoinURL(base, path string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base + path
	}
	if path == "" {
		return u.String()
	}
	// 确保路径以 / 开头
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = path
	return u.String()
}
