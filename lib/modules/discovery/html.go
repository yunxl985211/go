// Package discovery 中的 html.go 提供 HTML 实体编解码工具函数。
//
// 主要职责：
//   - HTML 字符转义与反转义
//   - HTML 实体（命名实体与数字实体）编码
//   - 适配 XSS Payload 构造与解码还原场景
package discovery

import (
	"html"
)

// HTMLEncode 对输入字符串进行 HTML 转义，转义 <、>、&、"、' 等特殊字符。
func HTMLEncode(s string) string {
	return html.EscapeString(s)
}

// HTMLDecode 对输入字符串进行 HTML 反转义，将 HTML 实体还原为对应字符。
func HTMLDecode(s string) string {
	return html.UnescapeString(s)
}

// HTMLEntityEncode 将输入字符串中的所有非 ASCII 字符编码为 HTML 数字实体（&#NNN; 形式）。
func HTMLEntityEncode(s string) string {
	var buf []rune
	for _, r := range s {
		if r > 127 {
			buf = append(buf, []rune("&#"+itoa(int(r))+";")...)
		} else {
			buf = append(buf, r)
		}
	}
	return string(buf)
}

// itoa 将整数转换为十进制字符串（仅用于本文件内部实体编码）。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf []byte
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	if neg {
		buf = append([]byte{'-'}, buf...)
	}
	return string(buf)
}
