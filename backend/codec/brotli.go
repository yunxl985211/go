// brotli.go 实现 Brotli 编解码器(RFC 7932)。
//
// 使用 github.com/andybalholm/brotli 实现。
// 编码: 将 input 压缩为 brotli 字节流(默认 level=9)。
// 解码: 还原 brotli 字节流。
package codec

import (
	"bytes"
	"errors"
	"io"

	"github.com/andybalholm/brotli"
)

// BrotliCodec 是 Brotli 编解码器。
type BrotliCodec struct{}

// Name 返回 "brotli"。
func (BrotliCodec) Name() string { return "brotli" }

// Encode 将 input 压缩为 brotli 字节流。
// 空输入返回空切片。
func (BrotliCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc := brotli.NewWriterLevel(&buf, brotli.BestCompression)
	if _, err := enc.Write(input); err != nil {
		_ = enc.Close()
		return nil, errors.New("brotli: write failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("brotli: close failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 brotli 字节流解压为原始字节。
// 非法 brotli 流返回 error。
func (BrotliCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	dec := brotli.NewReader(bytes.NewReader(input))
	out, err := io.ReadAll(dec)
	if err != nil {
		return nil, errors.New("brotli: decompress failed: " + err.Error())
	}
	return out, nil
}

func init() {
	Register(BrotliCodec{})
}
