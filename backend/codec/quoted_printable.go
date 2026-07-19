// quoted_printable.go 实现 Quoted-Printable 编解码器(RFC 2045)。
//
// 使用 mime/quotedprintable 实现。
// 编码: 可打印 ASCII(33-126 除 = 外)保留,其他字节编码为 =XX。
// 解码: 还原 =XX 转义,软换行(行末 =)合并。
package codec

import (
	"bytes"
	"errors"
	"io"
	"mime/quotedprintable"
)

// QuotedPrintableCodec 是 Quoted-Printable 编解码器。
type QuotedPrintableCodec struct{}

// Name 返回 "quoted_printable"。
func (QuotedPrintableCodec) Name() string { return "quoted_printable" }

// Encode 将 input 编码为 Quoted-Printable 字节序列。
// 空输入返回空切片。
func (QuotedPrintableCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	enc := quotedprintable.NewWriter(&buf)
	if _, err := enc.Write(input); err != nil {
		return nil, errors.New("quoted_printable: encode failed: " + err.Error())
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("quoted_printable: close encoder failed: " + err.Error())
	}
	return buf.Bytes(), nil
}

// Decode 将 Quoted-Printable 字节序列还原为原始字节。
// 非法 =XX 转义返回 error。
func (QuotedPrintableCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	dec := quotedprintable.NewReader(bytes.NewReader(input))
	out := make([]byte, 0, len(input))
	buf := make([]byte, 4096)
	for {
		n, err := dec.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, errors.New("quoted_printable: invalid input: " + err.Error())
		}
		if n == 0 {
			break
		}
	}
	return out, nil
}

func init() {
	Register(QuotedPrintableCodec{})
}
