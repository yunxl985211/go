// Package discovery 中的 base64.go 提供 Base64 编解码工具函数（多变种）。
//
// 主要职责：
//   - 标准与 URL 安全两种 Base64 编码
//   - 对应的解码能力
//   - 适配不同协议与传输场景对 Base64 字符集的要求
package discovery

import (
	"encoding/base64"
)

// Base64StdEncode 使用标准 Base64 字符集对输入字符串进行编码。
func Base64StdEncode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// Base64StdDecode 使用标准 Base64 字符集对输入字符串进行解码。
func Base64StdDecode(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Base64URLEncode 使用 URL 安全的 Base64 字符集对输入字符串进行编码。
func Base64URLEncode(s string) string {
	return base64.URLEncoding.EncodeToString([]byte(s))
}

// Base64URLDecode 使用 URL 安全的 Base64 字符集对输入字符串进行解码。
func Base64URLDecode(s string) (string, error) {
	b, err := base64.URLEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
