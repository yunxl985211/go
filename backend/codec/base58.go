// base58.go 实现 Base58 编解码器(比特币风格字母表)。
//
// 字母表为: 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
// (省去 0、O、I、l 等易混淆字符)。
//
// 不依赖外部库,直接实现 BigInteger 风格的进制转换。
package codec

import (
	"bytes"
	"errors"
)

// base58Alphabet 是比特币风格的 Base58 字母表。
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58Index 用于快速查找字符在字母表中的索引。
var base58Index = func() [128]int8 {
	var t [128]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		t[base58Alphabet[i]] = int8(i)
	}
	return t
}()

// Base58Codec 是 Base58 编解码器(比特币风格)。
type Base58Codec struct{}

// Name 返回 "base58"。
func (Base58Codec) Name() string { return "base58" }

// Encode 将 input 编码为 Base58 字节序列。
// 空输入返回空切片。前导 0 字节会映射为字母表第一个字符 '1'。
func (Base58Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// 统计前导零,每个前导零编码为一个 '1'。
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	// 预估输出长度: log(256)/log(58) ≈ 1.366。
	enc := make([]byte, 0, len(input)*137/100+1)
	// 大整数进制转换。
	acc := make([]byte, len(input))
	copy(acc, input)
	for hasNonZero(acc, zeros) {
		var rem uint32
		for i := zeros; i < len(acc); i++ {
			v := rem*256 + uint32(acc[i])
			acc[i] = byte(v / 58)
			rem = v % 58
		}
		enc = append(enc, base58Alphabet[rem])
	}
	// 反转结果(因为是从低位开始追加的)。
	for i, j := 0, len(enc)-1; i < j; i, j = i+1, j-1 {
		enc[i], enc[j] = enc[j], enc[i]
	}
	// 前导 '1'。
	prefix := bytes.Repeat([]byte{'1'}, zeros)
	return append(prefix, enc...), nil
}

// hasNonZero 判断 acc[zeros:] 是否还有非零字节。
func hasNonZero(acc []byte, zeros int) bool {
	for i := zeros; i < len(acc); i++ {
		if acc[i] != 0 {
			return true
		}
	}
	return false
}

// Decode 将 Base58 字节序列还原为原始字节。
// 非法字符返回 error。
func (Base58Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// 统计前导 '1',每个对应一个前导零字节。
	zeros := 0
	for zeros < len(input) && input[zeros] == '1' {
		zeros++
	}
	// 大整数进制转换: 每个输入字符对应 58 的幂。
	// 输出长度上限: log(58)/log(256) ≈ 0.733。
	out := make([]byte, 0, len(input)*733/1000+1)
	for i := zeros; i < len(input); i++ {
		c := input[i]
		if int(c) >= len(base58Index) || base58Index[c] < 0 {
			return nil, errors.New("base58: invalid character: " + string(rune(c)))
		}
		carry := uint32(base58Index[c])
		for j := 0; j < len(out); j++ {
			carry += uint32(out[j]) * 58
			out[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			out = append(out, byte(carry&0xff))
			carry >>= 8
		}
	}
	// 反转 out(从低位开始追加的)。
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	// 拼接前导零。
	prefix := bytes.Repeat([]byte{0}, zeros)
	return append(prefix, out...), nil
}

func init() {
	Register(Base58Codec{})
}
