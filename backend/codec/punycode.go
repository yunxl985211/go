// punycode.go 实现 Punycode 编解码器(RFC 3492)。
//
// Punycode 用于将 Unicode 字符串转换为 ASCII 字符串,
// 主要用于国际化域名(IDN)的 ACE 编码(如 "xn--..." 形式)。
// 本实现不依赖外部库,直接按 RFC 3492 算法实现。
package codec

import (
	"errors"
	"strings"
)

// Punycode 编解码常量(RFC 3492)。
const (
	punycodeBase        = 36
	punycodeTMin        = 1
	punycodeTMax        = 26
	punycodeSkew        = 38
	punycodeDamp        = 700
	punycodeInitialBias = 72
	punycodeInitialN    = 128
)

// PunycodeCodec 是 Punycode 编解码器。
type PunycodeCodec struct{}

// Name 返回 "punycode"。
func (PunycodeCodec) Name() string { return "punycode" }

// Encode 将 input 编码为 Punycode ASCII 字节序列。
// 输出不含 "xn--" 前缀(纯 Punycode)。
// 基本 ASCII 字符(0-127)按原顺序输出,非 ASCII 字符按 RFC 3492 编码追加在后。
// 空输入返回空切片。
func (PunycodeCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	runes := []rune(string(input))
	var (
		output    strings.Builder
		basicCnt  int
		n         int = punycodeInitialN
		delta     int
		bias      int = punycodeInitialBias
	)
	// 先输出所有基本 ASCII 字符。
	for _, r := range runes {
		if r < 0x80 {
			output.WriteRune(r)
			basicCnt++
		}
	}
	basic := basicCnt
	if basicCnt > 0 {
		output.WriteByte('-')
		basicCnt++
	}
	// 处理所有非 ASCII 字符。
	h := basicCnt
	for handled := basicCnt; handled < len(runes); h++ {
		// 找出最小未处理字符。
		m := 0x7fffffff
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		// 增加差值。
		delta += (m - n) * (h + 1)
		if delta < 0 {
			return nil, errors.New("punycode: overflow during encode")
		}
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := punycodeBase; ; k += punycodeBase {
					t := punycodeT(k, bias)
					if q < t {
						break
					}
					output.WriteByte(punycodeDigitToChar(t + (q-t)%(punycodeBase-t)))
					q = (q - t) / (punycodeBase - t)
				}
				output.WriteByte(punycodeDigitToChar(q))
				bias = punycodeAdapt(delta, h+1, h == basic)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return []byte(output.String()), nil
}

// Decode 将 Punycode ASCII 字节序列还原为原始 Unicode 字节序列。
// 输入应不含 "xn--" 前缀(纯 Punycode)。非法字符返回 error。
func (PunycodeCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	s := string(input)
	// 找到最后一个 '-'(基本字符与扩展部分的分隔符)。
	basicEnd := strings.LastIndex(s, "-")
	var output []rune
	if basicEnd > 0 {
		// 输出基本 ASCII 字符(在 '-' 之前)。
		for i := 0; i < basicEnd; i++ {
			c := s[i]
			if c >= 0x80 {
				return nil, errors.New("punycode: basic char out of range")
			}
			output = append(output, rune(c))
		}
	} else if basicEnd == 0 {
		// 以 '-' 开头表示没有基本字符,继续解码扩展部分。
		basicEnd = 0
	} else {
		// 没有 '-',整个串都是扩展部分。
		basicEnd = -1
	}
	var (
		n    = punycodeInitialN
		bias = punycodeInitialBias
		i    = 0
		pos  = basicEnd + 1
	)
	for pos < len(s) {
		oldI := i
		w := 1
		for k := punycodeBase; ; k += punycodeBase {
			if pos >= len(s) {
				return nil, errors.New("punycode: truncated input")
			}
			d, ok := punycodeCharToDigit(s[pos])
			if !ok {
				return nil, errors.New("punycode: invalid char at position " + itoaInt(int(pos)))
			}
			pos++
			i += d * w
			if i < 0 {
				return nil, errors.New("punycode: overflow during decode")
			}
			t := punycodeT(k, bias)
			if d < t {
				break
			}
			w *= punycodeBase - t
		}
		outLen := len(output) + 1
		bias = punycodeAdapt(i-oldI, outLen, oldI == 0)
		n += i / outLen
		i %= outLen
		// 在位置 i 处插入字符 n。
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return []byte(string(output)), nil
}

// punycodeT 计算 bias threshold。
func punycodeT(k, bias int) int {
	switch {
	case k <= bias+punycodeTMin:
		return punycodeTMin
	case k >= bias+punycodeTMax:
		return punycodeTMax
	default:
		return k - bias
	}
}

// punycodeAdapt 是 bias 自适应函数。
func punycodeAdapt(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= punycodeDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((punycodeBase-punycodeTMin)*punycodeTMax)/2 {
		delta /= punycodeBase - punycodeTMin
		k += punycodeBase
	}
	return k + (punycodeBase-punycodeTMin+1)*delta/(delta+punycodeSkew)
}

// punycodeDigitToChar 将 0-35 转换为小写字母或数字。
func punycodeDigitToChar(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

// punycodeCharToDigit 将字符转换为 0-35 的值。
func punycodeCharToDigit(c byte) (int, bool) {
	switch {
	case c >= 'a' && c <= 'z':
		return int(c - 'a'), true
	case c >= 'A' && c <= 'Z':
		return int(c - 'A'), true
	case c >= '0' && c <= '9':
		return int(c - '0' + 26), true
	default:
		return 0, false
	}
}

// itoaInt 简化版整数转字符串,避免引入 strconv。
func itoaInt(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

func init() {
	Register(PunycodeCodec{})
}
