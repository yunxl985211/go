// Package utils: http_utils.go 提供原始 HTTP 报文构建与解析、分片工具。
package utils

import (
	"bufio"
	"fmt"
	"net/url"
	"strings"
)

// BuildRawHTTP 构造原始 HTTP 请求报文
func BuildRawHTTP(method, rawURL string, headers map[string]string, body string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		// 解析失败时使用原始路径
		u = &url.URL{Path: rawURL}
	}

	path := u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	if path == "" {
		path = "/"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\n", method, path)
	if _, ok := headers["Host"]; !ok {
		fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	}
	for k, v := range headers {
		fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
	}
	if body != "" {
		fmt.Fprintf(&sb, "Content-Length: %d\r\n", len(body))
	}
	sb.WriteString("\r\n")
	if body != "" {
		sb.WriteString(body)
	}
	return sb.String()
}

// ParseRawHTTP 解析原始 HTTP 报文，返回方法、路径、头部、正文
func ParseRawHTTP(raw string) (method, path string, headers map[string]string, body string, err error) {
	headers = make(map[string]string)
	reader := bufio.NewReader(strings.NewReader(raw))

	// 请求行
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return "", "", nil, "", fmt.Errorf("read status line: %w", err)
	}
	statusLine = strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 3 {
		return "", "", nil, "", fmt.Errorf("invalid status line: %s", statusLine)
	}
	method = parts[0]
	path = parts[1]

	// 头部
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		headers[key] = val
	}

	// 正文
	rest, _ := reader.ReadString(0)
	body = rest
	return method, path, headers, body, nil
}

// SplitChunks 将字符串按指定大小切片
func SplitChunks(s string, size int) []string {
	if size <= 0 {
		return []string{s}
	}
	var chunks []string
	runes := []rune(s)
	for i := 0; i < len(runes); i += size {
		end := i + size
		if end > len(runes) {
			end = len(runes)
		}
		chunks = append(chunks, string(runes[i:end]))
	}
	return chunks
}
