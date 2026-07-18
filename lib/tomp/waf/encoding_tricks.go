// Package waf 中的 encoding_tricks.go 实现编码混淆模块。
//
// 主要职责：
//   - 支持多重 URL 编码
//   - 支持 Unicode 与 HTML 实体编码组合
//   - 对外暴露 MultiURLEncode 与 MixedEncode 接口
package waf

// EncodingTrick 是编码混淆器，对输入字符串应用多重或混合编码以绕过 WAF 规则匹配。
type EncodingTrick struct {
	// maxURLEncodeTimes 表示多重 URL 编码的最大次数。
	maxURLEncodeTimes int
}

// NewEncodingTrick 创建并返回一个新的编码混淆器实例。
func NewEncodingTrick() *EncodingTrick {
	return &EncodingTrick{
		maxURLEncodeTimes: 5,
	}
}

// MultiURLEncode 对输入字符串进行指定次数的 URL 编码，返回多重编码后的字符串。
func (e *EncodingTrick) MultiURLEncode(s string, times int) string {
	// 骨架实现：直接返回原字符串。
	_ = times
	return s
}

// MixedEncode 对输入字符串应用 Unicode 与 HTML 实体的混合编码，返回混淆后的字符串。
func (e *EncodingTrick) MixedEncode(s string) string {
	// 骨架实现：直接返回原字符串。
	return s
}
