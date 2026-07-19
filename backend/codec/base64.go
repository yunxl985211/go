// base64.go 实现标准 Base64 编解码器(RFC 4648)。
//
// 使用 encoding/base64.StdEncoding,字母表为
// A-Z a-z 0-9 + /,使用 = 进行 padding。
package codec

import (
	"encoding/base64"
	"errors"
)

// Base64Codec 是标准 Base64 编解码器。
type Base64Codec struct{}

// Name 返回 "base64"。
func (Base64Codec) Name() string { return "base64" }

// Encode 将 input 编码为标准 Base64 字符串字节序列。
// 空输入返回空切片。
func (Base64Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, base64.StdEncoding.EncodedLen(len(input)))
	base64.StdEncoding.Encode(out, input)
	return out, nil
}

// Decode 将 Base64 编码的字节序列还原为原始字节。
// 非法字符或长度不匹配返回 error。
func (Base64Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(input)))
	n, err := base64.StdEncoding.Decode(out, input)
	if err != nil {
		return nil, errors.New("base64: invalid input: " + err.Error())
	}
	return out[:n], nil
}

func init() {
	Register(Base64Codec{})
}
