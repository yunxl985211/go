// deflate.go 实现 Raw Deflate 编解码器(RFC 1951)。
//
// 使用 compress/flate 实现。
// 编码: 将 input 压缩为 raw deflate 字节流(无 zlib 头或 gzip 头)。
// 解码: 还原 raw deflate 字节流。
package codec

import (
	"bytes"
	"compress/flate"
	"errors"
	"io"
)

// DeflateCodec 是 Raw Deflate 编解码器。
type DeflateCodec struct{}

// Name 返回 "deflate"。
func (DeflateCodec) Name() string { return "deflate" }

// Encode 将 input 压缩为 raw deflate 字节流。
// 空输入返回空切片。
func (DeflateCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, errors.New("deflate: create encoder failed: " + err.Error())
	}
	if _, err := enc.Write(input); err != nil {
		_ = enc.Close()
		return nil, errors.New("deflate: write failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("deflate: close failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 raw deflate 字节流解压为原始字节。
// 非法 deflate 流返回 error。
func (DeflateCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	dec := flate.NewReader(bytes.NewReader(input))
	defer func() { _ = dec.Close() }()
	out, err := io.ReadAll(dec)
	if err != nil {
		return nil, errors.New("deflate: decompress failed: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(DeflateCodec{})
}
