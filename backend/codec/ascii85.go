// ascii85.go 实现 ASCII85(Asci85)编解码器。
//
// 使用 encoding/ascii85 实现,字母表为 ASCII 33('!')到 ASCII 117('u')。
// 编码时每 4 字节一组映射为 5 个 ASCII 字符,可选包裹 < ~>。
package codec

import (
	"bytes"
	"encoding/ascii85"
	"errors"
)

// ASCII85Codec 是 ASCII85 编解码器。
type ASCII85Codec struct{}

// Name 返回 "ascii85"。
func (ASCII85Codec) Name() string { return "ascii85" }

// Encode 将 input 编码为 ASCII85 字节序列。
// 输出不含 < ~> 包裹。空输入返回空切片。
func (ASCII85Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc := ascii85.NewEncoder(&buf)
	if _, err := enc.Write(input); err != nil {
		return nil, errors.New("ascii85: encode failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("ascii85: close encoder failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 ASCII85 字节序列还原为原始字节。
// 自动跳过空白字符,非法字符返回 error。
func (ASCII85Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// ascii85.Decode 接受 src(可含空白,会自动跳过),返回解码后的 dst 与消费的字节数。
	dst := make([]byte, len(input)*4)
	ndst, _, err := ascii85.Decode(dst, input, true)
	if err != nil {
		return nil, errors.New("ascii85: invalid input: " + err.Error())
	}
	return dst[:ndst], nil
}

func init() {
	Register(ASCII85Codec{})
}
