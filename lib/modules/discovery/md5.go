// Package discovery 中的 md5.go 提供 MD5 编解码工具函数（含变体）。
//
// 主要职责：
//   - 计算字符串的 MD5 摘要
//   - 支持双重 MD5 摘要
//   - 提供摘要比对能力（用于口令碰撞验证场景）
package discovery

import (
	"crypto/md5"
	"encoding/hex"
)

// MD5Hex 计算输入字符串的 MD5 摘要并以小写十六进制字符串返回。
func MD5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// MD5Double 对输入字符串先做一次 MD5，再对结果做一次 MD5，返回十六进制字符串。
func MD5Double(s string) string {
	return MD5Hex(MD5Hex(s))
}

// MD5Compare 比对给定的 MD5 摘要与明文字符串，若明文的 MD5 等于 hash 则返回 true。
func MD5Compare(hash, plain string) bool {
	return MD5Hex(plain) == hash
}
