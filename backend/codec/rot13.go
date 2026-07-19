// rot13.go 实现 ROT13 编解码器。
//
// ROT13 是 Caesar 位移为 13 的特例,由于英文 26 个字母,ROT13 自身即逆运算。
// 仅对 A-Z / a-z 字母字符做位移,其他字符保留。
package codec

// ROT13Codec 是 ROT13 编解码器。
type ROT13Codec struct{}

// Name 返回 "rot13"。
func (ROT13Codec) Name() string { return "rot13" }

// Encode 将 input 中的英文字母做 ROT13 位移。
// 空输入返回空切片。
func (ROT13Codec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rotByte(input, 13), nil
}

// Decode 与 Encode 等价(ROT13 自对称)。
func (ROT13Codec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	return rotByte(input, 13), nil
}

// rotByte 对 input 中的英文字母做 shift 位移,非字母字符保留。
// shift 可为负数。仅处理 ASCII 字母,不处理 Unicode 字母变体。
func rotByte(input []byte, shift int) []byte {
	out := make([]byte, len(input))
	// 归一化 shift 到 [0, 26)。
	shift = ((shift%26) + 26) % 26
	for i, c := range input {
		switch {
		case c >= 'A' && c <= 'Z':
			out[i] = byte('A' + (int(c-'A')+shift)%26)
		case c >= 'a' && c <= 'z':
			out[i] = byte('a' + (int(c-'a')+shift)%26)
		default:
			out[i] = c
		}
	}
	return out
}

func init() {
	Register(ROT13Codec{})
}
