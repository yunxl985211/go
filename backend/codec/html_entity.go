// html_entity.go 实现 HTML 实体编解码器。
//
// 编码: ASCII 可打印字母数字保留,其他字符编码为 &#NN; 十进制实体。
// 解码: 使用 html.UnescapeString 还原 &#NN; / &#xNN; / 命名实体。
package codec

import (
	"errors"
	"html"
	"strings"
)

// HTMLEntityCodec 是 HTML 实体编解码器。
type HTMLEntityCodec struct{}

// Name 返回 "html_entity"。
func (HTMLEntityCodec) Name() string { return "html_entity" }

// Encode 将 input 编码为 HTML 实体字节序列。
// ASCII 字母数字(a-z, A-Z, 0-9)保持原样,其他字符编码为 &#NN; 形式。
// 空输入返回空切片。
func (HTMLEntityCodec) Encode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	var b strings.Builder
	b.Grow(len(input) * 4)
	for _, r := range string(input) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		// 用 &#NN; 十进制实体表示其他字符。
		b.WriteRune('&')
		b.WriteRune('#')
		b.WriteString(itoaUint32(uint32(r)))
		b.WriteRune(';')
	}
	return []byte(b.String()), nil
}

// Decode 将 HTML 实体字节序列还原为原始字节。
// 支持 &#NN;、&#xNN; 与命名实体(如 &lt; &gt; &amp; &quot; &apos;)。
// 非法输入返回 error(经 html.UnescapeString 处理后无法识别的部分会原样保留)。
func (HTMLEntityCodec) Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	// html.UnescapeString 永远不返回错误,无法识别的实体原样保留。
	// 此处仅做长度校验。
	if !strings.Contains(string(input), "&") {
		return nil, errors.New("html_entity: no entity marker '&' found")
	}
	return []byte(html.UnescapeString(string(input))), nil
}

// itoaUint32 将 v 转换为十进制字符串,内部辅助函数避免引入 strconv
// 到热路径(实际可改用 strconv,此实现仅用于保持依赖最小)。
func itoaUint32(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	pos := len(buf)
	for v > 0 {
		pos--
		buf[pos] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[pos:])
}

func init() {
	Register(HTMLEntityCodec{})
}
