// unicode_escape.go 实现 \uXXXX 形式的 Unicode 转义编解码器。
//
// 编码: ASCII 可打印字符(0x20-0x7e)保留,其他字符编码为 \uXXXX;
//       BMP 之外使用 surrogate pair。
// 解码: 识别 \uXXXX 与 surrogate pair,不合法的转义原样保留。
package codec

import (
	"strings"
	"unicode/utf16"
)

// UnicodeEscapeCodec 是 \uXXXX 形式 Unicode 转义编解码器。
type UnicodeEscapeCodec struct{}

// Name 返回 "unicode_escape"。
func (UnicodeEscapeCodec) Name() string { return "unicode_escape" }

// Encode 将 input 编码为 \uXXXX 形式的 ASCII 转义序列。
// ASCII 可打印字符(0x20-0x7e)保留原样,其他字符编码为 \uXXXX。
// BMP 之外的字符使用 surrogate pair。
// 空输入返回空切片。
func (UnicodeEscapeCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	b.Grow(len(input) * 6)
	for _, r := range string(input) {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			continue
		}
		if r <= 0xffff {
			b.WriteString(`\u`)
			b.WriteString(hex4(r))
		} else {
			r1, r2 := utf16.EncodeRune(r)
			b.WriteString(`\u`)
			b.WriteString(hex4(r1))
			b.WriteString(`\u`)
			b.WriteString(hex4(r2))
		}
	}
	return []byte(b.String()), nil
}

// Decode 将 \uXXXX 形式的转义序列解码回原始字符串。
// 不合法的转义(如 \u 后不足 4 个十六进制字符)原样保留。
// 解码 surrogate pair 为完整 rune。
// 空输入返回空切片。
func (UnicodeEscapeCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	b.Grow(len(input))
	s := string(input)
	i := 0
	for i < len(s) {
		if i+5 < len(s) && s[i] == '\\' && s[i+1] == 'u' {
			r1, ok := parseHex4Local(s[i+2 : i+6])
			if ok {
				if isHighSurrogateLocal(r1) && i+11 < len(s) &&
					s[i+6] == '\\' && s[i+7] == 'u' {
					r2, ok2 := parseHex4Local(s[i+8 : i+12])
					if ok2 && isLowSurrogateLocal(r2) {
						r := utf16.DecodeRune(r1, r2)
						if r > 0 {
							b.WriteRune(r)
							i += 12
							continue
						}
					}
				}
				b.WriteRune(r1)
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return []byte(b.String()), nil
}

// parseHex4Local 解析 4 个十六进制字符为 rune。
// 长度不为 4 或包含非十六进制字符时返回 (0, false)。
func parseHex4Local(s string) (rune, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		c := s[i]
		var v rune
		switch {
		case c >= '0' && c <= '9':
			v = rune(c - '0')
		case c >= 'a' && c <= 'f':
			v = rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = rune(c-'A') + 10
		default:
			return 0, false
		}
		r = r<<4 | v
	}
	return r, true
}

// isHighSurrogateLocal 判断 rune 是否为 UTF-16 高代理项。
func isHighSurrogateLocal(r rune) bool {
	return r >= 0xd800 && r <= 0xdbff
}

// isLowSurrogateLocal 判断 rune 是否为 UTF-16 低代理项。
func isLowSurrogateLocal(r rune) bool {
	return r >= 0xdc00 && r <= 0xdfff
}

func init() {
	Register(UnicodeEscapeCodec{})
}
