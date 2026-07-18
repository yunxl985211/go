// Package discovery 中的 unicode.go 提供 Unicode 编解码工具函数（8/16/32 位）。
//
// 主要职责：
//   - 字符串与 Unicode 转义形式之间的互转
//   - UTF-16 编码字节序列生成
//   - 适配多字节字符的编码场景与 Payload 构造需求
package discovery

import (
	"encoding/binary"
	"strconv"
	"unicode/utf16"
)

// UnicodeEncode 将输入字符串中的非 ASCII 字符编码为 \uXXXX 形式的转义字符串。
func UnicodeEncode(s string) string {
	var buf []rune
	for _, r := range s {
		if r > 127 {
			hex := strconv.FormatInt(int64(r), 16)
			for len(hex) < 4 {
				hex = "0" + hex
			}
			buf = append(buf, []rune("\\u"+hex)...)
		} else {
			buf = append(buf, r)
		}
	}
	return string(buf)
}

// UnicodeDecode 将 \uXXXX 形式的转义字符串还原为原始字符串。
func UnicodeDecode(s string) (string, error) {
	var buf []rune
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		if i+5 < len(runes) && runes[i] == '\\' && runes[i+1] == 'u' {
			hex := string(runes[i+2 : i+6])
			v, err := strconv.ParseInt(hex, 16, 32)
			if err == nil {
				buf = append(buf, rune(v))
				i += 5
				continue
			}
		}
		buf = append(buf, runes[i])
	}
	return string(buf), nil
}

// UTF16Encode 将输入字符串按 UTF-16 小端序编码为字节切片。
func UTF16Encode(s string) []byte {
	codes := utf16.Encode([]rune(s))
	buf := make([]byte, len(codes)*2)
	for i, c := range codes {
		binary.LittleEndian.PutUint16(buf[i*2:], c)
	}
	return buf
}
