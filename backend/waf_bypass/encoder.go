// encoder.go 实现基于编码的 WAF 绕过技术。
//
// EncoderEvasion 支持 base64、url、hex、html_entity、unicode_escape、double_encode
// 六种编码方式,通过 params["algorithm"] 选择,通过 params["iterations"] 控制迭代次数。
//
// 完整 codec 包(包含更丰富的编解码链、gzip、AES 等)将在 Phase 5 实现,
// 此处仅基于标准库实现基础编码,以满足 WAF 绕过模块当前的需求。
package waf_bypass

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"shadowless/backend/utils"
)

// EncoderEvasion 通过对 payload 进行编码绕过基于明文关键字的 WAF 规则。
//
// 支持 algorithm:
//   - base64: 标准 base64 编码
//   - url: URL 查询参数编码
//   - hex: 十六进制编码(不带 0x 前缀)
//   - html_entity: HTML 实体编码(十进制 &#NN; 形式)
//   - unicode_escape: \uXXXX 形式 Unicode 转义
//   - double_encode: 二次 URL 编码(适用于已 URL 编码的 payload)
type EncoderEvasion struct{}

// NewEncoderEvasion 创建一个新的 EncoderEvasion 实例。
func NewEncoderEvasion() *EncoderEvasion {
	return &EncoderEvasion{}
}

// Apply 实现 Evasion 接口。
// params["algorithm"] 指定编码方式(默认 "url")。
// params["iterations"] 指定迭代次数(默认 1)。
// 不支持的 algorithm 返回错误。
func (e EncoderEvasion) Apply(input []byte, params map[string]interface{}) ([]byte, error) {
	if len(input) == 0 {
		return nil, nil
	}
	algorithm := "url"
	if a, ok := params["algorithm"].(string); ok && a != "" {
		algorithm = strings.ToLower(a)
	}
	iterations := 1
	if i, ok := toInt(params["iterations"]); ok && i > 0 {
		iterations = i
	}
	data := input
	for i := 0; i < iterations; i++ {
		out, err := encodeOnce(data, algorithm)
		if err != nil {
			return nil, fmt.Errorf("encoder: iteration %d (%s): %w", i+1, algorithm, err)
		}
		data = out
	}
	return data, nil
}

// Name 返回 "encoder"。
func (e EncoderEvasion) Name() string { return "encoder" }

// encodeOnce 对 data 执行一次指定算法的编码。
func encodeOnce(data []byte, algorithm string) ([]byte, error) {
	switch algorithm {
	case "base64":
		return []byte(base64.StdEncoding.EncodeToString(data)), nil
	case "url":
		return []byte(url.QueryEscape(string(data))), nil
	case "hex":
		return []byte(hex.EncodeToString(data)), nil
	case "html_entity":
		return []byte(htmlEntityEncode(string(data))), nil
	case "unicode_escape":
		return []byte(utils.ToUnicodeEscape(string(data))), nil
	case "double_encode":
		// 二次 URL 编码: 先 URL 编码一次,再对 % 字符做 URL 编码。
		once := url.QueryEscape(string(data))
		twice := url.QueryEscape(once)
		return []byte(twice), nil
	default:
		return nil, fmt.Errorf("unknown algorithm: %s", algorithm)
	}
}

// htmlEntityEncode 将字符串编码为 HTML 实体 &#NN; 形式(十进制)。
// 仅对 ASCII 可打印字符做实体编码,保留 ASCII 字母数字以维持 payload 可读性。
func htmlEntityEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 6)
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "&#%d;", r)
	}
	return b.String()
}
