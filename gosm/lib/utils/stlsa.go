// Package utils: stlsa.go 提供主动扫描辅助函数：Payload 构建、响应特征匹配。
package utils

import (
	"regexp"
	"strings"
	"text/template"
)

// BuildPayload 根据模板字符串和变量构造 Payload
// 模板使用 Go text/template 语法：{{.name}}
func BuildPayload(tpl string, vars map[string]string) string {
	t, err := template.New("payload").Parse(tpl)
	if err != nil {
		return tpl
	}
	var sb strings.Builder
	if err := t.Execute(&sb, vars); err != nil {
		return tpl
	}
	return sb.String()
}

// MatchResponse 检查响应体是否匹配任一模式（字符串包含或正则）
func MatchResponse(body string, patterns []string) bool {
	for _, p := range patterns {
		if matchPattern(body, p) {
			return true
		}
	}
	return false
}

// matchPattern 单个模式匹配：尝试正则，失败则退化为字符串包含
func matchPattern(body, pattern string) bool {
	// 尝试正则匹配
	if re, err := regexp.Compile(pattern); err == nil {
		if re.MatchString(body) {
			return true
		}
		return false
	}
	// 退化为字符串包含
	return strings.Contains(body, pattern)
}

// MatchAll 检查响应体匹配全部模式
func MatchAll(body string, patterns []string) bool {
	for _, p := range patterns {
		if !matchPattern(body, p) {
			return false
		}
	}
	return true
}

// ExtractMatches 从响应体中提取所有匹配
func ExtractMatches(body, pattern string) []string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return re.FindAllString(body, -1)
}

// ExtractGroup 提取第一个匹配的第一个分组
func ExtractGroup(body, pattern string) string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ""
	}
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}
