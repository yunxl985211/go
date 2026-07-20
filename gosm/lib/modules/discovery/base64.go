// Package discovery 提供信息探测与编解码功能：主机发现、端口扫描、
// 服务指纹、统一编解码调度器等。
//
// 本文件 base64.go 提供 Base64 编解码，封装 lib/utils 并扩展变体。
package discovery

import (
	"encoding/base64"

	"gosm/lib/utils"
)

// Base64Encode 标准 Base64 编码
func Base64Encode(s string) string {
	return utils.Base64Encode(s)
}

// Base64Decode 标准 Base64 解码
func Base64Decode(s string) (string, error) {
	return utils.Base64Decode(s)
}

// Base64URLEncode URL 安全的 Base64 编码
func Base64URLEncode(s string) string {
	return base64.URLEncoding.EncodeToString([]byte(s))
}

// Base64URLDecode URL 安全的 Base64 解码
func Base64URLDecode(s string) (string, error) {
	b, err := base64.URLEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Base64RawEncode 无填充 Base64 编码
func Base64RawEncode(s string) string {
	return base64.RawStdEncoding.EncodeToString([]byte(s))
}

// Base64RawDecode 无填充 Base64 解码
func Base64RawDecode(s string) (string, error) {
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
