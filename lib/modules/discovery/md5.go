// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// md5.go 实现 MD5 编解码工具：对输入字符串计算 MD5 摘要（32 位小写十六进制）。
// 由于 MD5 为单向哈希算法，Decode 操作将返回 ErrNotReversible。
package discovery

import (
	"crypto/md5"
	"encoding/hex"
)

// MD5Codec 实现 MD5 哈希编解码器，符合 Codec 接口。
// 该算法不可逆，仅支持 Encode（计算摘要）。
type MD5Codec struct {
	// Upper 为 true 时返回大写十六进制摘要，否则返回小写。
	Upper bool
}

// Name 返回算法名称 "md5"。
func (m MD5Codec) Name() string { return "md5" }

// Encode 对输入字符串计算 MD5 摘要，返回 32 位十六进制字符串。
// 大小写由 Upper 字段控制。
func (m MD5Codec) Encode(input string) (string, error) {
	// TODO: 计算 md5.Sum([]byte(input))，使用 hex.EncodeToString 输出
	// TODO: 根据 Upper 字段决定是否转大写
	sum := md5.Sum([]byte(input))
	out := hex.EncodeToString(sum[:])
	if m.Upper {
		// TODO: 转大写处理（strings.ToUpper）
		_ = out
	}
	return out, nil
}

// Decode 始终返回 ErrNotReversible，因为 MD5 不可逆。
func (m MD5Codec) Decode(input string) (string, error) {
	// TODO: 返回 ErrNotReversible 并忽略 input
	_ = input
	return "", ErrNotReversible
}

