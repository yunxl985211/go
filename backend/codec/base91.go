// base91.go 实现 basE91 编解码器。
//
// basE91 由 Joachim Henke 设计,使用 91 个可打印 ASCII 字符,
// 比 Base85 更适合于二进制数据,且兼容 7-bit 传输。
// 字母表为:
//
//	A-Z a-z 0-9 !#$%&()*+,./:;<=>?@[]^_`{|}~"
//
// 实现参考: https://base91.sourceforge.net/
package codec

import (
	"errors"
	"strconv"
)

// base91Alphabet 是 basE91 字母表。
const base91Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\""

// base91DecodeTable 是反向查找表,值为字母表索引,非法字符为 -1。
var base91DecodeTable = func() [256]int {
	var t [256]int
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base91Alphabet); i++ {
		t[base91Alphabet[i]] = i
	}
	return t
}()

// Base91Codec 是 basE91 编解码器。
type Base91Codec struct{}

// Name 返回 "base91"。
func (Base91Codec) Name() string { return "base91" }

// Encode 将 input 编码为 basE91 字节序列。
// 空输入返回空切片。
func (Base91Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var (
		out []byte
		b   uint32 // 累积位缓冲
		n   uint32 // 缓冲中有效位数
	)
	for _, c := range input {
		b |= uint32(c) << n
		n += 8
		if n > 13 {
			v := b & 8191
			if v > 88 {
				b >>= 13
				n -= 13
			} else {
				v = b & 16383
				b >>= 14
				n -= 14
			}
			out = append(out, base91Alphabet[v%91])
			out = append(out, base91Alphabet[v/91])
		}
	}
	if n > 0 {
		out = append(out, base91Alphabet[b%91])
		if n > 7 || b > 90 {
			out = append(out, base91Alphabet[b/91])
		}
	}
	return out, nil
}

// Decode 将 basE91 字节序列还原为原始字节。
// 非法字符返回 error。
func (Base91Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var (
		out []byte
		b   uint32 // 累积位缓冲
		n   uint32 // 缓冲中有效位数
		v   = -1  // 等待配对的第一个字符值
	)
	for i, c := range input {
		idx := base91DecodeTable[c]
		if idx < 0 {
			return nil, errors.New("base91: invalid character at position " + strconv.Itoa(i))
		}
		if v < 0 {
			v = idx
		} else {
			v += idx * 91
			b |= uint32(v) << n
			if v > 8191 {
				n += 14
			} else {
				n += 13
			}
			for n >= 8 {
				out = append(out, byte(b&0xff))
				b >>= 8
				n -= 8
			}
			v = -1
		}
	}
	if v >= 0 {
		out = append(out, byte((b|uint32(v)<<n)&0xff))
	}
	return out, nil
}

func init() {
	Register(Base91Codec{})
}
