// base64url.go 实现 URL safe 的 Base64 编解码器(RFC 4648)。
//
// 使用 encoding/base64.URLEncoding,字母表为
// A-Z a-z 0-9 - _(替代 + /),使用 = 进行 padding。
// 适用于 URL/文件名场景。
package codec

import (
	"encoding/base64"
	"errors"
)

// Base64URLCodec 是 URL safe Base64 编解码器。
type Base64URLCodec struct{}

// Name 返回 "base64url"。
func (Base64URLCodec) Name() string { return "base64url" }

// Encode 将 input 编码为 URL safe Base64 字节序列。
// 空输入返回空切片。
func (Base64URLCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, base64.URLEncoding.EncodedLen(len(input)))
	base64.URLEncoding.Encode(out, input)
	return out, nil
}

// Decode 将 URL safe Base64 字节序列还原为原始字节。
// 非法字符或长度不匹配返回 error。
func (Base64URLCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, base64.URLEncoding.DecodedLen(len(input)))
	n, err := base64.URLEncoding.Decode(out, input)
	if err != nil {
		return nil, errors.New("base64url: invalid input: " + err.Error())
	}
	return out[:n], nil
}

func init() {
	Register(Base64URLCodec{})
}
