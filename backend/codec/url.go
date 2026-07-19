// url.go 实现 URL percent-encoding 编解码器。
//
// 编码使用 net/url.QueryEscape(空格编码为 +),
// 解码使用 net/url.QueryUnescape。
package codec

import (
	"errors"
	"net/url"
)

// URLCodec 是 URL percent-encoding 编解码器。
type URLCodec struct{}

// Name 返回 "url"。
func (URLCodec) Name() string { return "url" }

// Encode 将 input 按 URL 查询参数规则进行 percent-encoding。
// 空格编码为 +,非安全字符编码为 %XX。
// 空输入返回空切片。
func (URLCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return []byte(url.QueryEscape(string(input))), nil
}

// Decode 将 URL percent-encoded 字节序列还原为原始字节。
// 非法 %XX 转义返回 error。
func (URLCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	s, err := url.QueryUnescape(string(input))
	if err != nil {
		return nil, errors.New("url: invalid input: " + err.Error())
	}
	return []byte(s), nil
}

func init() {
	Register(URLCodec{})
}
