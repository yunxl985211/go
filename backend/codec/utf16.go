// utf16.go 实现 UTF-16 编解码器(RFC 2781)。
//
// 编码: 输入作为 UTF-8 字节序列,输出为 UTF-16 字节序列。
//       默认使用大端序(Big-Endian)并带 BOM(0xFE 0xFF)。
// 解码: 识别 BOM 决定字节序;无 BOM 时按大端序处理。
//       输出为 UTF-8 字节序列。
package codec

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

// UTF16Codec 是 UTF-16 编解码器。
type UTF16Codec struct{}

// Name 返回 "utf16"。
func (UTF16Codec) Name() string { return "utf16" }

// Encode 将 input(作为 UTF-8)编码为 UTF-16 大端序字节序列,带 BOM。
// 空输入返回空切片。
func (UTF16Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// 解码 UTF-8 为 runes。
	runes := make([]rune, 0, utf8.RuneCount(input))
	for i := 0; i < len(input); {
		r, size := utf8.DecodeRune(input[i:])
		if r == utf8.RuneError && size == 1 {
			return nil, errors.New("utf16: invalid UTF-8 input")
		}
		runes = append(runes, r)
		i += size
	}
	// 编码 runes 为 UTF-16 码元。
	u16 := utf16.Encode(runes)
	// 输出 BOM(0xFE 0xFF) + 大端序字节。
	out := make([]byte, 2+2*len(u16))
	out[0] = 0xfe
	out[1] = 0xff
	for i, v := range u16 {
		binary.BigEndian.PutUint16(out[2+2*i:], v)
	}
	return out, nil
}

// Decode 将 UTF-16 字节序列还原为 UTF-8 字节序列。
// 识别 BOM(0xFE 0xFF 大端 / 0xFF 0xFE 小端)决定字节序;
// 无 BOM 时默认大端序。
func (UTF16Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	if len(input)%2 != 0 {
		return nil, errors.New("utf16: input length must be even")
	}
	var (
		data    = input
		bigEnd  = true
	)
	// 识别 BOM。
	if len(data) >= 2 {
		if data[0] == 0xfe && data[1] == 0xff {
			bigEnd = true
			data = data[2:]
		} else if data[0] == 0xff && data[1] == 0xfe {
			bigEnd = false
			data = data[2:]
		}
	}
	if len(data)%2 != 0 {
		return nil, errors.New("utf16: input length after BOM must be even")
	}
	u16 := make([]uint16, len(data)/2)
	for i := range u16 {
		if bigEnd {
			u16[i] = binary.BigEndian.Uint16(data[2*i:])
		} else {
			u16[i] = binary.LittleEndian.Uint16(data[2*i:])
		}
	}
	runes := utf16.Decode(u16)
	// 编码 runes 为 UTF-8。
	out := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		buf := make([]byte, 4)
		n := utf8.EncodeRune(buf, r)
		out = append(out, buf[:n]...)
	}
	return out, nil
}

func init() {
	Register(UTF16Codec{})
}
