// Package discovery 提供 GOSM 资产发现与编解码能力。
//
// base64.go 实现 Base64 编解码工具：对字符串进行标准 Base64 / URL Safe Base64 编解码。
package discovery

import (
	"encoding/base64"
)

// Base64Codec 实现 Base64 编解码器，符合 Codec 接口。
// 支持标准 Base64 与 URL Safe Base64 两种变体。
type Base64Codec struct {
	// URLSafe 为 true 时使用 URLEncoding（- 与 _ 替换 + 与 /），否则使用 StdEncoding。
	URLSafe bool
	// Raw 为 true 时不输出末尾填充符 "="。
	Raw bool
}

// Name 返回算法名称 "base64"。
func (b Base64Codec) Name() string { return "base64" }

// Encode 将输入字符串编码为 Base64 字符串。
// 编码变体由 URLSafe 与 Raw 字段控制。
func (b Base64Codec) Encode(input string) (string, error) {
	// TODO: 根据 URLSafe 与 Raw 选择 *base64.Encoding
	// TODO: 调用 EncodeToString 返回结果
	enc := b.encoding()
	return enc.EncodeToString([]byte(input)), nil
}

// Decode 将 Base64 字符串解码为原始字符串。
// 自动兼容填充缺失与变体差异。
func (b Base64Codec) Decode(input string) (string, error) {
	// TODO: 自动识别标准/URLSafe 变体，按需补齐填充
	// TODO: 调用 DecodeString 返回结果
	enc := b.encoding()
	out, err := enc.DecodeString(input)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// encoding 根据配置返回对应的 *base64.Encoding 实例。
func (b Base64Codec) encoding() *base64.Encoding {
	// TODO: 组合 URLSafe 与 Raw 选择对应 Encoding
	switch {
	case b.URLSafe && b.Raw:
		return base64.RawURLEncoding
	case b.URLSafe:
		return base64.URLEncoding
	case b.Raw:
		return base64.RawStdEncoding
	default:
		return base64.StdEncoding
	}
}

