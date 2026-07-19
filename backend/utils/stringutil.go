// stringutil.go 提供字符串变形工具,主要用于 WAF 规避场景下的 payload 变异,
// 包括随机大小写、空字节插入、SQL 注释插入、关键字替换、payload 切分与
// Unicode 转义编解码。
//
// 所有函数均不修改输入字符串,可被并发安全调用。
package utils

import (
	"math/rand"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// RandomCase 对输入字符串的每个字母字符以约 50% 概率翻转大小写,
// 用于绕过基于关键字大小写的 WAF 规则。非字母字符保持不变。
func RandomCase(s string) string {
	if s == "" {
		return s
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			if rand.Intn(2) == 0 {
				c = c - 'a' + 'A'
			}
		} else if c >= 'A' && c <= 'Z' {
			if rand.Intn(2) == 0 {
				c = c - 'A' + 'a'
			}
		}
		b[i] = c
	}
	return string(b)
}

// InsertNullBytes 在指定字节位置插入 NUL 字节(\x00),
// 用于混淆 WAF 解析器(部分 WAF 在遇到 NUL 时会截断字符串,
// 从而绕过关键字检测)。
// positions 中的位置按字节偏移计,越界位置会被忽略。
// 位置相同会插入多个 NUL。返回新字符串,不修改原串。
//
// 例如 InsertNullBytes("SELECT", []int{3}) 返回 "SEL\x00ECT"。
func InsertNullBytes(s string, positions []int) string {
	if s == "" || len(positions) == 0 {
		return s
	}
	// 去重并排序位置,便于线性构造。
	posSet := make(map[int]struct{}, len(positions))
	for _, p := range positions {
		if p >= 0 && p <= len(s) {
			posSet[p] = struct{}{}
		}
	}
	if len(posSet) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(posSet))
	for i := 0; i <= len(s); i++ {
		if _, ok := posSet[i]; ok {
			b.WriteByte(0)
		}
		if i < len(s) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// InsertComment 在输入字符串中按 SQL 风格插入注释,用于绕过基于
// 关键字连续匹配的 WAF 规则。例如对 "UNION SELECT" 插入注释 "/**/"
// 可得到 "UN/**/ION SEL/**/ECT" 之类。
//
// 当 comment 为空时默认使用 "/**/"。
// 函数会把输入按空白切分为 token,在每个 token 内部中间位置插入注释,
// 用于打散关键字。
func InsertComment(s string, comment string) string {
	if s == "" {
		return s
	}
	if comment == "" {
		comment = "/**/"
	}
	tokens := strings.Fields(s)
	for i, tok := range tokens {
		if len(tok) < 2 {
			continue
		}
		mid := len(tok) / 2
		tokens[i] = tok[:mid] + comment + tok[mid:]
	}
	return strings.Join(tokens, " ")
}

// ReplaceKeyword 将 s 中所有出现的 old 子串替换为 new 子串,
// 等价于 strings.ReplaceAll(s, old, new),封装为关键字替换原语以便调用方
// 在 WAF 规避 pipeline 中统一引用。
func ReplaceKeyword(s, old, new string) string {
	if old == "" {
		return s
	}
	return strings.ReplaceAll(s, old, new)
}

// SplitPayload 将 payload 字符串切分为 chunks 个近似等长的子串。
// 不足时返回单个元素(即原串);chunks <= 0 时按 1 处理。
// 切分按 rune 处理,避免破坏多字节字符。
// 若 n >= chunks,则返回恰好 chunks 个子串(前 n%chunks 个子串长度多 1);
// 若 n < chunks,则返回 n 个子串(每个 1 字符),不足 chunks 个。
// 主要用于分块传输编码绕过场景。
func SplitPayload(payload string, chunks int) []string {
	if chunks <= 0 {
		chunks = 1
	}
	if chunks == 1 {
		return []string{payload}
	}
	runes := []rune(payload)
	n := len(runes)
	if n == 0 {
		return []string{""}
	}
	if chunks > n {
		// 切片数不可能多于字符数,每个字符一块。
		chunks = n
	}
	base := n / chunks
	remainder := n % chunks
	out := make([]string, 0, chunks)
	idx := 0
	for i := 0; i < chunks; i++ {
		size := base
		if i < remainder {
			size++
		}
		end := idx + size
		if end > n {
			end = n
		}
		out = append(out, string(runes[idx:end]))
		idx = end
	}
	return out
}

// ToUnicodeEscape 将输入字符串编码为 \\uXXXX 形式的 ASCII 转义序列。
// ASCII 字母数字与常见标点(可打印 ASCII,32-126)保持原样,
// 其他字符(包括非 ASCII 多字节字符)编码为 \\uXXXX 形式。
// BMP 之外的字符(需要 surrogate pair)也会被正确编码。
// 主要用于 XSS/JSON 上下文的 Unicode 转义绕过。
func ToUnicodeEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 6)
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			continue
		}
		if r <= 0xffff {
			b.WriteString(toUnicodeHex4(r))
		} else {
			// surrogate pair
			r1, r2 := utf16.EncodeRune(r)
			b.WriteString(toUnicodeHex4(r1))
			b.WriteString(toUnicodeHex4(r2))
		}
	}
	return b.String()
}

// toUnicodeHex4 将 0-0xFFFF 的 rune 格式化为 "\\uXXXX" 字符串。
func toUnicodeHex4(r rune) string {
	const hex = "0123456789abcdef"
	return string([]byte{
		'\\', 'u',
		hex[(r>>12)&0xf],
		hex[(r>>8)&0xf],
		hex[(r>>4)&0xf],
		hex[r&0xf],
	})
}

// FromUnicodeEscape 将 \\uXXXX 形式的转义序列解码回原始字符串。
// 不合法的转义(如 \\u 后不足 4 个十六进制字符)会被原样保留。
// 解码 surrogate pair 为完整 rune。
// 主要配合 ToUnicodeEscape 与外部 Unicode payload 的解析使用。
func FromUnicodeEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		// 查找 "\u" 起始位置。
		if i+5 < len(s) && s[i] == '\\' && s[i+1] == 'u' {
			r1, ok := parseHex4(s[i+2 : i+6])
			if ok {
				// 检查是否为 high surrogate,后跟 low surrogate。
				if isHighSurrogate(r1) && i+11 < len(s) &&
					s[i+6] == '\\' && s[i+7] == 'u' {
					r2, ok2 := parseHex4(s[i+8 : i+12])
					if ok2 && isLowSurrogate(r2) {
						r := utf16.DecodeRune(r1, r2)
						if r != utf8.RuneError {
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
	return b.String()
}

// parseHex4 解析 4 个十六进制字符为 rune。
// 长度不为 4 或包含非十六进制字符时返回 (0, false)。
func parseHex4(s string) (rune, bool) {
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

// isHighSurrogate 判断 rune 是否为 UTF-16 高代理项。
func isHighSurrogate(r rune) bool {
	return r >= 0xd800 && r <= 0xdbff
}

// isLowSurrogate 判断 rune 是否为 UTF-16 低代理项。
func isLowSurrogate(r rune) bool {
	return r >= 0xdc00 && r <= 0xdfff
}
