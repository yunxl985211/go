// Package discovery 中的 url.go 提供 URL 编解码工具函数。
//
// 主要职责：
//   - 对字符串进行 URL 编码与解码
//   - 支持双重 URL 编码以应对特殊场景（如 WAF 绕过、Payload 构造）
package discovery

import (
	"net/url"
)

// URLEncode 对输入字符串进行标准 URL 编码，返回编码后的字符串。
func URLEncode(s string) string {
	return url.QueryEscape(s)
}

// URLDecode 对输入字符串进行 URL 解码，返回解码后的字符串与可能的错误。
func URLDecode(s string) (string, error) {
	return url.QueryUnescape(s)
}

// DoubleURLEncode 对输入字符串进行两次 URL 编码，常用于绕过 WAF 的过滤逻辑。
func DoubleURLEncode(s string) string {
	return URLEncode(URLEncode(s))
}
