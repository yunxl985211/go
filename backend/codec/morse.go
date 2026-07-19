// morse.go 实现 Morse 编解码器。
//
// Morse 编码将英文字母、数字与少量标点转换为点划序列,
// 字符之间用单个空格分隔,词之间用斜杠 '/' 分隔。
// 字母大小写不敏感(统一按大写处理)。
package codec

import (
	"errors"
	"strings"
)

// morseTable 是字符到 Morse 码的映射表。
var morseTable = map[byte]string{
	'A': ".-",
	'B': "-...",
	'C': "-.-.",
	'D': "-..",
	'E': ".",
	'F': "..-.",
	'G': "--.",
	'H': "....",
	'I': "..",
	'J': ".---",
	'K': "-.-",
	'L': ".-..",
	'M': "--",
	'N': "-.",
	'O': "---",
	'P': ".--.",
	'Q': "--.-",
	'R': ".-.",
	'S': "...",
	'T': "-",
	'U': "..-",
	'V': "...-",
	'W': ".--",
	'X': "-..-",
	'Y': "-.--",
	'Z': "--..",
	'0': "-----",
	'1': ".----",
	'2': "..---",
	'3': "...--",
	'4': "....-",
	'5': ".....",
	'6': "-....",
	'7': "--...",
	'8': "---..",
	'9': "----.",
	'.': ".-.-.-",
	',': "--..--",
	'?': "..--..",
	'\'': ".----.",
	'!': "-.-.--",
	'/': "-..-.",
	'(': "-.--.",
	')': "-.--.-",
	'&': ".-...",
	':': "---...",
	';': "-.-.-.",
	'=': "-...-",
	'+': ".-.-.",
	'-': "-....-",
	'_': "..--.-",
	'"': ".-..-.",
	'$': "...-..-",
	'@': ".--.-.",
}

// morseReverse 是 Morse 码到字符的反向映射表。
var morseReverse = func() map[string]byte {
	m := make(map[string]byte, len(morseTable))
	for c, code := range morseTable {
		m[code] = c
	}
	return m
}()

// MorseCodec 是 Morse 编解码器。
type MorseCodec struct{}

// Name 返回 "morse"。
func (MorseCodec) Name() string { return "morse" }

// Encode 将 input 中的字母、数字与标点编码为 Morse 点划序列。
// 字符之间用单空格分隔,原输入中的空格用 '/' 表示。
// 不支持的字符跳过。空输入返回空切片。
func (MorseCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	first := true
	for _, c := range input {
		if c == ' ' {
			if !first {
				b.WriteByte(' ')
			}
			b.WriteByte('/')
			first = false
			continue
		}
		upper := c
		if c >= 'a' && c <= 'z' {
			upper = c - 'a' + 'A'
		}
		code, ok := morseTable[upper]
		if !ok {
			// 跳过不支持的字符。
			continue
		}
		if !first {
			b.WriteByte(' ')
		}
		b.WriteString(code)
		first = false
	}
	return []byte(b.String()), nil
}

// Decode 将 Morse 点划序列还原为原始字节。
// 字符之间以空格分隔,'/' 表示原输入中的空格。
// 非法码字返回 error。
func (MorseCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// strings.Fields 会按任意空白字符切分,并合并连续空白。
	tokens := strings.Fields(string(input))
	var b strings.Builder
	for _, tok := range tokens {
		if tok == "/" {
			b.WriteByte(' ')
			continue
		}
		c, ok := morseReverse[tok]
		if !ok {
			return nil, errors.New("morse: unknown code: " + tok)
		}
		b.WriteByte(c)
	}
	return []byte(b.String()), nil
}

func init() {
	Register(MorseCodec{})
}
