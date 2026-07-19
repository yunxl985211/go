// zlib.go 实现 Zlib 编解码器(RFC 1950)。
//
// 使用 compress/zlib 实现。
// 编码: 将 input 压缩为 zlib 字节流(默认 level=9)。
// 解码: 还原 zlib 字节流。
package codec

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
)

// ZlibCodec 是 Zlib 编解码器。
type ZlibCodec struct{}

// Name 返回 "zlib"。
func (ZlibCodec) Name() string { return "zlib" }

// Encode 将 input 压缩为 zlib 字节流。
// 空输入返回空切片。
func (ZlibCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, errors.New("zlib: create encoder failed: " + err.Error())
	}
	if _, err := enc.Write(input); err != nil {
		_ = enc.Close()
		return nil, errors.New("zlib: write failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("zlib: close failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 zlib 字节流解压为原始字节。
// 非法 zlib 流返回 error。
func (ZlibCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	dec, err := zlib.NewReader(bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("zlib: invalid input: " + err.Error())
	}
	defer func() { _ = dec.Close() }()
	out, err := io.ReadAll(dec)
	if err != nil {
		return nil, errors.New("zlib: decompress failed: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(ZlibCodec{})
}
