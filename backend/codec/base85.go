// base85.go 实现 RFC 1924 风格的 Base85 编解码器。
//
// 字母表为: 0-9 A-Z a-z !#$%&()*+-;<=>?@^_`{|}~
// (共 85 个字符,与 ascii85 不同)。
//
// RFC 1924 Base85 把每 4 字节(32 位)数据编码为 5 个 Base85 字符,
// 相比 Base64 节省约 7% 空间。本实现手工实现进制转换。
package codec

import (
	"encoding/binary"
	"errors"
)

// base85Alphabet 是 RFC 1924 Base85 字母表。
const base85Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

// base85DecodeTable 是反向查找表,值为字母表索引,非法字符为 -1。
var base85DecodeTable = func() [256]int {
	var t [256]int
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base85Alphabet); i++ {
		t[base85Alphabet[i]] = i
	}
	return t
}()

// Base85Codec 是 RFC 1924 风格 Base85 编解码器。
type Base85Codec struct{}

// Name 返回 "base85"。
func (Base85Codec) Name() string { return "base85" }

// Encode 将 input 编码为 Base85 字节序列。
// 每 4 字节一组映射为 5 个字符;末尾不足 4 字节按 0 填充,
// 输出时按剩余字节数追加对应数量的字符(无 padding 字符)。
// 空输入返回空切片。
func (Base85Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, 0, (len(input)+3)/4*5)
	i := 0
	for ; i+4 <= len(input); i += 4 {
		v := binary.BigEndian.Uint32(input[i:])
		out = appendBase85Chars(out, v, 5)
	}
	// 处理末尾不足 4 字节的部分。
	remaining := len(input) - i
	if remaining > 0 {
		var buf [4]byte
		copy(buf[:], input[i:])
		v := binary.BigEndian.Uint32(buf[:])
		// 输出 remaining+1 个字符。
		out = appendBase85Chars(out, v, remaining+1)
	}
	return out, nil
}

// appendBase85Chars 将 v 编码为 count 个 base85 字符追加到 out。
func appendBase85Chars(out []byte, v uint32, count int) []byte {
	var chars [5]byte
	for i := 4; i >= 0; i-- {
		chars[i] = base85Alphabet[v%85]
		v /= 85
	}
	return append(out, chars[:count]...)
}

// Decode 将 Base85 字节序列还原为原始字节。
// 输入长度必须是 5 的倍数(无 padding 字符场景)。
// 非法字符返回 error。
func (Base85Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// 输入按 5 字符分组;末尾不足 5 字符按需处理。
	out := make([]byte, 0, len(input)/5*4)
	i := 0
	for ; i+5 <= len(input); i += 5 {
		v, err := decodeBase85Chunk(input[i : i+5])
		if err != nil {
			return nil, err
		}
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		out = append(out, buf[:]...)
	}
	// 处理末尾 1-4 个字符。
	remaining := len(input) - i
	if remaining > 0 {
		// remaining 字符对应 remaining-1 字节(末尾不足部分)。
		if remaining < 2 {
			return nil, errors.New("base85: trailing single character is invalid")
		}
		// 把末尾 remaining 字符补 0 到 5 字符再解码。
		var chunk [5]byte
		copy(chunk[:], input[i:])
		// '0' 在字母表索引为 0,可直接用作 0 填充。
		for j := remaining; j < 5; j++ {
			chunk[j] = '0'
		}
		v, err := decodeBase85Chunk(chunk[:])
		if err != nil {
			return nil, err
		}
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		// 仅追加 remaining-1 个字节。
		out = append(out, buf[:remaining-1]...)
	}
	return out, nil
}

// decodeBase85Chunk 把 5 个 base85 字符解码为 uint32。
func decodeBase85Chunk(chunk []byte) (uint32, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		c := chunk[i]
		idx := base85DecodeTable[c]
		if idx < 0 {
			return 0, errors.New("base85: invalid character: " + string(rune(c)))
		}
		v = v*85 + uint32(idx)
	}
	return v, nil
}

func init() {
	Register(Base85Codec{})
}
