// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// html.go 实现 HTML 编解码工具：对字符串中的 HTML 特殊字符（< > & " '）进行实体转义与反转义。
package discovery

import (
	"html"
)

// HTMLCodec 实现 HTML 实体编解码器，符合 Codec 接口。
// 默认仅转义必要的 5 个字符，可通过 EscapeAll 扩展为全量实体转义。
type HTMLCodec struct {
	// EscapeAll 为 true 时使用全量实体转义（如中文转 &#xxxx;），否则仅转义特殊字符。
	EscapeAll bool
}

// Name 返回算法名称 "html"。
func (h HTMLCodec) Name() string { return "html" }

// Encode 对输入字符串进行 HTML 实体转义。
// 默认转义 < > & " '，EscapeAll 为 true 时全量转义。
func (h HTMLCodec) Encode(input string) (string, error) {
	// TODO: 根据 EscapeAll 选择 html.EscapeString 或全量实体编码
	// TODO: 全量转义需自行实现字符到 &#decimal; 的映射
	if h.EscapeAll {
		// TODO: 实现全量实体转义（包括非 ASCII 字符）
		_ = input
		return html.EscapeString(input), nil
	}
	return html.EscapeString(input), nil
}

// Decode 对 HTML 实体字符串进行反转义，还原原始字符。
// 同时兼容数字实体（&#1234; / &#x4D2;）与命名实体。
func (h HTMLCodec) Decode(input string) (string, error) {
	// TODO: 调用 html.UnescapeString，处理未知命名实体
	return html.UnescapeString(input), nil
}

