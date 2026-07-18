// Package waf 实现 WAF 绕过核心能力（编码混淆子模块）。
package waf

// EncodingKind 表示编码混淆使用的编码类型。
type EncodingKind string

const (
	// EncodingURL 表示 URL 编码（百分号编码）。
	EncodingURL EncodingKind = "url"
	// EncodingDoubleURL 表示双重 URL 编码。
	EncodingDoubleURL EncodingKind = "double_url"
	// EncodingUnicode 表示 Unicode 编码（\uXXXX / %uXXXX）。
	EncodingUnicode EncodingKind = "unicode"
	// EncodingHTMLEntity 表示 HTML 实体编码（十进制 / 十六进制）。
	EncodingHTMLEntity EncodingKind = "html_entity"
	// EncodingHex 表示十六进制编码。
	EncodingHex EncodingKind = "hex"
	// EncodingMixed 表示多种编码不规则组合。
	EncodingMixed EncodingKind = "mixed"
)

// EncodingTricks 提供多重编码、变体编码与不规则编码混淆能力。
// 支持 URL / Unicode / HTML 实体编码的任意组合，用于规避基于关键词匹配的 WAF 规则。
type EncodingTricks struct {
	// kinds 启用的编码类型集合（按应用顺序）。
	kinds []EncodingKind
	// rounds 编码轮次（多重编码层数）。
	rounds int
}

// NewEncodingTricks 构造编码混淆器实例。
func NewEncodingTricks(kinds []EncodingKind, rounds int) *EncodingTricks {
	return &EncodingTricks{kinds: kinds, rounds: rounds}
}

// Encode 对原始 payload 按指定编码链进行混淆编码。
func (e *EncodingTricks) Encode(payload string) (string, error) {
	// TODO: 按 kinds 顺序逐层应用编码（URL → Unicode → HTML 实体等）
	// TODO: 按 rounds 重复应用多层编码
	// TODO: 在编码间插入随机大小写变形以打破规则匹配
	return "", nil
}

// Decode 反向解码（用于验证编码正确性与回显测试）。
func (e *EncodingTricks) Decode(encoded string) (string, error) {
	// TODO: 按 kinds 逆序逐层解码
	return "", nil
}

// Variants 生成同一 payload 的多种编码变体（用于 fuzzing 探测最优绕过）。
func (e *EncodingTricks) Variants(payload string) []string {
	// TODO: 遍历 kinds 的子集与 rounds 区间，生成 N 个变体
	return nil
}

