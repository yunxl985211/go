// base16.go 实现 Base16(十六进制大写)编解码器(RFC 4648)。
//
// 使用 encoding/hex 实现,编码输出为大写 A-F。
// 与 hex 编解码器的差异:base16 输出大写,hex 输出小写。
package codec

import (
	"encoding/hex"
	"errors"
	"strings"
)

// Base16Codec 是 Base16(十六进制大写)编解码器。
type Base16Codec struct{}

// Name 返回 "base16"。
func (Base16Codec) Name() string { return "base16" }

// Encode 将 input 编码为大写十六进制字节序列。
// 空输入返回空切片。
func (Base16Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, hex.EncodedLen(len(input)))
	hex.Encode(out, input)
	// hex.Encode 输出为小写,base16 语义为大写。
	return []byte(strings.ToUpper(string(out))), nil
}

// Decode 将十六进制字节序列还原为原始字节。
// 大小写不敏感,非法字符或长度为奇数返回 error。
func (Base16Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	if len(input)%2 != 0 {
		return nil, errors.New("base16: odd length hex string")
	}
	out := make([]byte, hex.DecodedLen(len(input)))
	// hex.Decode 不接受大写,先转小写。
	lower := strings.ToLower(string(input))
	if _, err := hex.Decode(out, []byte(lower)); err != nil {
		return nil, errors.New("base16: invalid hex: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(Base16Codec{})
}
