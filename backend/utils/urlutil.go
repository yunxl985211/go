// urlutil.go 提供 URL 解析与构造工具函数,包括解析、拼接、追加查询参数、
// 提取域名与判断 HTTPS。
//
// 所有函数均不发起网络请求,仅做字符串与 URL 结构操作,可被并发安全调用。
package utils

import (
	"net/url"
	"strings"
)

// ParseURL 解析原始 URL 字符串为 *url.URL。
// 解析失败时返回错误。允许相对 URL,但 schema/host 可能为空。
func ParseURL(rawurl string) (*url.URL, error) {
	return url.Parse(rawurl)
}

// JoinURL 将 base 与 path 拼接为完整 URL。
// 处理 base 结尾与 path 开头的斜杠,保证恰好一个斜杠分隔。
// 若 path 为空,返回 base(去除尾部多余斜杠)。
// base 为空时返回空字符串。
func JoinURL(base, path string) string {
	if base == "" {
		return ""
	}
	base = strings.TrimRight(base, "/")
	if path == "" {
		return base
	}
	path = strings.TrimLeft(path, "/")
	return base + "/" + path
}

// AddQueryParam 在 rawurl 上追加单个查询参数(key=value),
// 自动 URL-escape value,保留原有查询参数。
// 若 rawurl 解析失败,原样返回。
func AddQueryParam(rawurl, key, value string) string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return rawurl
	}
	q := u.Query()
	q.Add(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// ExtractDomain 从 rawurl 中提取域名(不带端口与协议)。
// 解析失败或 URL 不含 host 时返回空字符串。
// 例如: "https://example.com:8443/path?a=1" -> "example.com"
func ExtractDomain(rawurl string) string {
	u, err := url.Parse(rawurl)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	return host
}

// IsHTTPS 判断 rawurl 是否使用 https 协议。
// 大小写不敏感。解析失败返回 false。
func IsHTTPS(rawurl string) bool {
	u, err := url.Parse(rawurl)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https")
}
