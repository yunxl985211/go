// gzip.go 实现 Gzip 编解码器(RFC 1952)。
//
// 使用 compress/gzip 实现。
// 编码: 将 input 压缩为 gzip 字节流(默认 level=9)。
// 解码: 还原 gzip 字节流。
package codec

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
)

// GzipCodec 是 Gzip 编解码器。
type GzipCodec struct{}

// Name 返回 "gzip"。
func (GzipCodec) Name() string { return "gzip" }

// Encode 将 input 压缩为 gzip 字节流。
// 空输入返回空切片。
func (GzipCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, errors.New("gzip: create encoder failed: " + err.Error())
	}
	if _, err := enc.Write(input); err != nil {
		_ = enc.Close()
		return nil, errors.New("gzip: write failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("gzip: close failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 gzip 字节流解压为原始字节。
// 非法 gzip 流返回 error。
func (GzipCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	dec, err := gzip.NewReader(bytes.NewReader(input))
	if err != nil {
		return nil, errors.New("gzip: invalid input: " + err.Error())
	}
	defer func() { _ = dec.Close() }()
	out, err := io.ReadAll(dec)
	if err != nil {
		return nil, errors.New("gzip: decompress failed: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(GzipCodec{})
}
