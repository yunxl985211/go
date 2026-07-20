// Package discovery: unicode.go 提供 Unicode 转义编解码（\uXXXX 形式）。
package discovery

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// UnicodeEncode 将字符串中的非 ASCII 字符转为 \uXXXX 形式
func UnicodeEncode(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r < 128 {
			sb.WriteRune(r)
		} else {
			sb.WriteString(fmt.Sprintf(`\u%04x`, r))
		}
	}
	return sb.String()
}

// UnicodeEncodeAll 将所有字符转为 \uXXXX 形式（包括 ASCII）
func UnicodeEncodeAll(s string) string {
	var sb strings.Builder
	for _, r := range s {
		sb.WriteString(fmt.Sprintf(`\u%04x`, r))
	}
	return sb.String()
}

// UnicodeDecode 将 \uXXXX 形式还原为字符串
func UnicodeDecode(s string) string {
	return unicodeEscapeRe.ReplaceAllStringFunc(s, func(match string) string {
		hex := match[2:]
		n, err := strconv.ParseInt(hex, 16, 32)
		if err != nil {
			return match
		}
		return string(rune(n))
	})
}

// UnicodeDecodeMixed 处理混合的 \uXXXX 和 \UXXXXXXXX 形式
func UnicodeDecodeMixed(s string) string {
	// 先处理 8 位
	re8 := regexp.MustCompile(`\\U([0-9a-fA-F]{8})`)
	s = re8.ReplaceAllStringFunc(s, func(match string) string {
		hex := match[2:]
		n, err := strconv.ParseInt(hex, 16, 64)
		if err != nil {
			return match
		}
		return string(rune(n))
	})
	return UnicodeDecode(s)
}
