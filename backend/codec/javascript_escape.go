// javascript_escape.go 实现 JavaScript 字符串转义编解码器。
//
// 编码: 对非可打印 ASCII 与非 ASCII 字符使用 \xNN 或 \uXXXX 转义;
//       反斜杠、单引号、双引号使用 \\ \' \"。
// 解码: 识别 \xNN、\uXXXX、\n、\r、\t、\b、\f、\v、\0、\\、\'、\" 等转义。
package codec

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
)

// JavaScriptEscapeCodec 是 JavaScript 字符串转义编解码器。
type JavaScriptEscapeCodec struct{}

// Name 返回 "javascript_escape"。
func (JavaScriptEscapeCodec) Name() string { return "javascript_escape" }

// Encode 将 input 编码为 JavaScript 字符串转义形式。
// 空输入返回空切片。
func (JavaScriptEscapeCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	b.Grow(len(input) * 4)
	for _, r := range string(input) {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\v':
			b.WriteString(`\v`)
		case 0:
			b.WriteString(`\0`)
		default:
			if r >= 0x20 && r <= 0x7e {
				b.WriteRune(r)
			} else if r <= 0xff {
				// \xNN 用于字节级转义。
				b.WriteString(`\x`)
				b.WriteString(padHex2(byte(r)))
			} else if r <= 0xffff {
				b.WriteString(`\u`)
				b.WriteString(hex4(r))
			} else {
				// BMP 之外使用 surrogate pair。
				r1, r2 := utf16.EncodeRune(r)
				b.WriteString(`\u`)
				b.WriteString(hex4(r1))
				b.WriteString(`\u`)
				b.WriteString(hex4(r2))
			}
		}
	}
	return []byte(b.String()), nil
}

// Decode 将 JavaScript 转义字节序列还原为原始字节。
// 不识别的转义序列会原样保留(如 \d 保留为 \d)。
// 非法 \xXX 或 \uXXXX 返回 error。
func (JavaScriptEscapeCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	b.Grow(len(input))
	s := string(input)
	i := 0
	for i < len(s) {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i+1 >= len(s) {
			// 末尾单独反斜杠,原样保留。
			b.WriteByte(s[i])
			i++
			continue
		}
		c := s[i+1]
		switch c {
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'v':
			b.WriteByte('\v')
			i += 2
		case '0':
			b.WriteByte(0)
			i += 2
		case '\\':
			b.WriteByte('\\')
			i += 2
		case '\'':
			b.WriteByte('\'')
			i += 2
		case '"':
			b.WriteByte('"')
			i += 2
		case 'x':
			if i+3 >= len(s) {
				return nil, errors.New("javascript_escape: truncated \\x escape")
			}
			v, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err != nil {
				return nil, errors.New("javascript_escape: invalid \\x escape: " + err.Error())
			}
			b.WriteByte(byte(v))
			i += 4
		case 'u':
			if i+5 >= len(s) {
				return nil, errors.New("javascript_escape: truncated \\u escape")
			}
			v, err := strconv.ParseUint(s[i+2:i+6], 16, 16)
			if err != nil {
				return nil, errors.New("javascript_escape: invalid \\u escape: " + err.Error())
			}
			r := rune(v)
			// 处理 surrogate pair: 高代理后跟 \uLOW。
			if v >= 0xd800 && v <= 0xdbff && i+11 < len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
				v2, err2 := strconv.ParseUint(s[i+8:i+12], 16, 16)
				if err2 == nil && v2 >= 0xdc00 && v2 <= 0xdfff {
					r = utf16.DecodeRune(rune(v), rune(v2))
					i += 12
					b.WriteRune(r)
					continue
				}
			}
			b.WriteRune(r)
			i += 6
		default:
			// 不识别的转义,原样保留反斜杠与字符。
			b.WriteByte(s[i])
			i++
		}
	}
	return []byte(b.String()), nil
}

// padHex2 将 v 格式化为两位十六进制字符串(小写)。
func padHex2(v byte) string {
	const hex = "0123456789abcdef"
	return string([]byte{hex[(v>>4)&0xf], hex[v&0xf]})
}

// hex4 将 v 格式化为四位十六进制字符串(小写)。
func hex4(v rune) string {
	const hex = "0123456789abcdef"
	return string([]byte{
		hex[(v>>12)&0xf],
		hex[(v>>8)&0xf],
		hex[(v>>4)&0xf],
		hex[v&0xf],
	})
}

func init() {
	Register(JavaScriptEscapeCodec{})
}
