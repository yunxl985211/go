// hex.go 实现小写十六进制编解码器。
//
// 使用 encoding/hex 实现,编码输出为小写 a-f。
// 与 base16 编解码器的差异: hex 输出小写,base16 输出大写。
package codec

import (
	"encoding/hex"
	"errors"
)

// HexCodec 是小写十六进制编解码器。
type HexCodec struct{}

// Name 返回 "hex"。
func (HexCodec) Name() string { return "hex" }

// Encode 将 input 编码为小写十六进制字节序列。
// 空输入返回空切片。
func (HexCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, hex.EncodedLen(len(input)))
	hex.Encode(out, input)
	return out, nil
}

// Decode 将十六进制字节序列还原为原始字节。
// 大小写不敏感,非法字符或长度为奇数返回 error。
func (HexCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	if len(input)%2 != 0 {
		return nil, errors.New("hex: odd length hex string")
	}
	out := make([]byte, hex.DecodedLen(len(input)))
	if _, err := hex.Decode(out, input); err != nil {
		return nil, errors.New("hex: invalid hex: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(HexCodec{})
}
