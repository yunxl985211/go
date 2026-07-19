// rot47.go 实现 ROT47 编解码器。
//
// ROT47 在 ASCII 33('!')到 126('~')共 94 个字符的范围内做 47 位移,
// 用于混淆 URL、User-Agent 等可打印 ASCII 字符串。
// 由于范围大小为 94,ROT47 自身即逆运算。
package codec

// ROT47Codec 是 ROT47 编解码器。
type ROT47Codec struct{}

// Name 返回 "rot47"。
func (ROT47Codec) Name() string { return "rot47" }

// Encode 将 input 中的可打印 ASCII 字符(33-126)做 ROT47 位移。
// 空输入返回空切片。
func (ROT47Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rot47Byte(input), nil
}

// Decode 与 Encode 等价(ROT47 自对称)。
func (ROT47Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rot47Byte(input), nil
}

// rot47Byte 对 input 中的可打印 ASCII 字符做 ROT47 位移。
// 范围外的字符(包括 NUL、空格等)保留不变。
func rot47Byte(input []byte) []byte {
	out := make([]byte, len(input))
	for i, c := range input {
		if c >= 33 && c <= 126 {
			// 47 位移,共 94 个字符。
			out[i] = 33 + ((c - 33 + 47) % 94)
		} else {
			out[i] = c
		}
	}
	return out
}

func init() {
	Register(ROT47Codec{})
}
