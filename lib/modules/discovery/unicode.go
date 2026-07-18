// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// unicode.go 实现 Unicode 编解码工具：支持 \uXXXX 转义序列与原始 Unicode 字符之间的互转。
// 主要用于 Payload 构造与 WAF 绕过场景下的字符变形。
package discovery

import (
	"strconv"
	"strings"
)

// UnicodeCodec 实现 Unicode 转义编解码器，符合 Codec 接口。
// 支持 \uXXXX 4 位与 \UXXXXXXXX 8 位两种转义形式。
type UnicodeCodec struct {
	// UseLongForm 为 true 时使用 8 位 \UXXXXXXXX 形式，否则使用 4 位 \uXXXX。
	UseLongForm bool
	// EscapeASCII 为 true 时连 ASCII 字符也进行 \uXXXX 转义，否则仅转义非 ASCII。
	EscapeASCII bool
}

// Name 返回算法名称 "unicode"。
func (u UnicodeCodec) Name() string { return "unicode" }

// Encode 将输入字符串编码为 Unicode 转义序列。
// 转义形式由 UseLongForm 控制，转义范围由 EscapeASCII 控制。
func (u UnicodeCodec) Encode(input string) (string, error) {
	// TODO: 遍历 rune，根据 EscapeASCII 决定是否转义 ASCII 字符
	// TODO: 根据 UseLongForm 输出 \uXXXX 或 \UXXXXXXXX
	var b strings.Builder
	for _, r := range input {
		if u.EscapeASCII || r > 0x7F {
			// TODO: 格式化为转义序列
			b.WriteString(unicodeEscape(r, u.UseLongForm))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String(), nil
}

// Decode 将 Unicode 转义序列还原为原始字符串。
// 同时兼容 \uXXXX 与 \UXXXXXXXX，以及大小写 u/U。
func (u UnicodeCodec) Decode(input string) (string, error) {
	// TODO: 使用正则或状态机扫描 \uXXXX / \UXXXXXXXX 序列
	// TODO: 调用 strconv.ParseInt 解析十六进制，重组为 rune
	var b strings.Builder
	i := 0
	for i < len(input) {
		// TODO: 识别转义前缀并解析后续十六进制字符
		b.WriteByte(input[i])
		i++
	}
	return b.String(), nil
}

// unicodeEscape 将单个 rune 格式化为 Unicode 转义字符串。
func unicodeEscape(r rune, longForm bool) string {
	// TODO: 根据 longForm 选择 %08x 或 %04x 格式化
	if longForm {
		return "\\U" + padHex(strconv.FormatInt(int64(r), 16), 8)
	}
	return "\\u" + padHex(strconv.FormatInt(int64(r), 16), 4)
}

// padHex 在十六进制字符串前补 0 至指定宽度。
func padHex(s string, width int) string {
	// TODO: 计算需要补 0 的数量并前置拼接
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

