// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// url.go 实现 URL 编解码工具：对字符串进行 URL 编码（百分号编码）与解码，
// 兼容 RFC 3986 标准与 Go 标准库 net/url 行为。
package discovery

import (
	"net/url"
)

// URLCodec 实现 URL 编解码器，符合 Codec 接口。
// 支持完整 URL 与单个查询参数值的编解码。
type URLCodec struct {
	// FullURL 为 true 时对整个字符串进行编码（含特殊字符），
	// 为 false 时仅对查询参数值进行编码（保留分隔符）。
	FullURL bool
}

// Name 返回算法名称 "url"。
func (u URLCodec) Name() string { return "url" }

// Encode 对输入字符串执行 URL 编码（百分号编码）。
// 当 FullURL 为 true 时使用 QueryEscape 行为编码全部特殊字符。
func (u URLCodec) Encode(input string) (string, error) {
	// TODO: 根据 FullURL 选择 PathEscape 或 QueryEscape
	// TODO: 处理空字符串与非法字符
	return url.QueryEscape(input), nil
}

// Decode 对输入字符串执行 URL 解码。
// 同时兼容 + 与 %20 表示的空格。
func (u URLCodec) Decode(input string) (string, error) {
	// TODO: 调用 url.QueryUnescape，处理无效的 %XX 序列错误
	return url.QueryUnescape(input)
}

