// Package discovery: html.go 提供 HTML 实体编解码。
package discovery

import (
	"html"
	"strings"

	"gosm/lib/utils"
)

// HTMLEscape 转义 HTML 特殊字符
func HTMLEscape(s string) string {
	return utils.HTMLEscape(s)
}

// HTMLUnescape 反转义 HTML 实体
func HTMLUnescape(s string) string {
	return utils.HTMLUnescape(s)
}

// HTMLEscapeStandard 使用标准库转义（仅转义 <, >, &, ', "）
func HTMLEscapeStandard(s string) string {
	return html.EscapeString(s)
}

// HTMLUnescapeStandard 使用标准库反转义
func HTMLUnescapeStandard(s string) string {
	return html.UnescapeString(s)
}

// StripHTMLTags 移除所有 HTML 标签
func StripHTMLTags(s string) string {
	var sb strings.Builder
	inTag := false
	for _, r := range s {
		switch r {
		case '<':
			inTag = true
		case '>':
			inTag = false
		default:
			if !inTag {
				sb.WriteRune(r)
			}
		}
	}
	return sb.String()
}
